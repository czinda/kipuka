//! OCSP stapling (RFC 6066 §8) and must-staple (RFC 7633): real handshakes,
//! with responses signed by the OpenSSL OCSP responder.

use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use kipuka::config::{ClientAuthMode, TlsConfig};
use kipuka::tls::{TlsEndpoint, build_tls_acceptor, build_tls_endpoint};
use openssl::ocsp::{OcspResponse, OcspResponseStatus};
use openssl::ssl::{SslConnector, SslMethod, StatusType};

fn openssl(dir: &Path, args: &[&str]) {
    let output = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// `ca.pem`, and `server.pem` (leaf then CA) with `extensions`.
struct Pki {
    dir: tempfile::TempDir,
}

impl Pki {
    fn new(extensions: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        #[rustfmt::skip]
        openssl(path, &[
            "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-keyout", "ca.key",
            "-out", "ca.pem", "-days", "2", "-subj", "/CN=Stapling Test CA",
        ]);
        #[rustfmt::skip]
        openssl(path, &[
            "req", "-newkey", "rsa:2048", "-noenc", "-keyout", "server.key",
            "-out", "server.csr", "-subj", "/CN=est.example.test",
        ]);
        std::fs::write(
            path.join("server.ext"),
            format!("subjectAltName=DNS:est.example.test\n{extensions}\n"),
        )
        .unwrap();
        #[rustfmt::skip]
        openssl(path, &[
            "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-set_serial", "0x1001", "-days", "2", "-extfile", "server.ext", "-out", "leaf.pem",
        ]);
        let chain = [read(path, "leaf.pem"), read(path, "ca.pem")].concat();
        std::fs::write(path.join("server.pem"), chain).unwrap();
        Self { dir }
    }

    fn file(&self, name: &str) -> String {
        self.dir.path().join(name).to_str().unwrap().into()
    }

    /// Set what the CA database says about the server certificate:
    /// `V` (valid), `R` (revoked), or `None` (not listed).
    fn set_status(&self, status: Option<char>) {
        let line = match status {
            Some('R') => "R\t491231000000Z\t250101000000Z\t1001\tunknown\t/CN=est\n",
            Some('V') => "V\t491231000000Z\t\t1001\tunknown\t/CN=est\n",
            _ => "",
        };
        std::fs::write(self.dir.path().join("index.txt"), line).unwrap();
    }

    fn tls(&self, stapling: bool, responder: Option<String>) -> TlsConfig {
        let mut config = TlsConfig {
            enabled: true,
            cert_file: self.file("server.pem"),
            key_file: self.file("server.key"),
            ca_file: self.file("ca.pem"),
            client_auth: ClientAuthMode::None,
            ..Default::default()
        };
        config.ocsp_stapling.enabled = stapling;
        config.ocsp_stapling.responder_url = responder;
        config
    }
}

fn read(dir: &Path, name: &str) -> Vec<u8> {
    std::fs::read(dir.join(name)).unwrap()
}

fn endpoint(config: &TlsConfig) -> Result<TlsEndpoint, String> {
    #[allow(deprecated)] // as in main.rs
    let _ = rustls::crypto::ring::default_provider().install_default();
    build_tls_endpoint(config, None, None).map_err(|e| e.to_string())
}

/// What the responder signs with, and how many requests it has answered.
struct Responder {
    dir: std::path::PathBuf,
    signer: &'static str,
    requests: AtomicUsize,
    last: Mutex<Vec<u8>>,
}

/// An HTTP OCSP responder on `listener`, signing with `<signer>.pem`/`.key`.
fn serve_ocsp(
    pki: &Pki,
    listener: tokio::net::TcpListener,
    signer: &'static str,
) -> Arc<Responder> {
    async fn answer(State(ocsp): State<Arc<Responder>>, body: axum::body::Bytes) -> Vec<u8> {
        ocsp.requests.fetch_add(1, Ordering::SeqCst);
        std::fs::write(ocsp.dir.join("req.der"), &body).unwrap();
        let (cert, key) = (
            format!("{}.pem", ocsp.signer),
            format!("{}.key", ocsp.signer),
        );
        #[rustfmt::skip]
        openssl(&ocsp.dir, &[
            "ocsp", "-index", "index.txt", "-CA", "ca.pem", "-rsigner", &cert, "-rkey", &key,
            "-ndays", "1", "-reqin", "req.der", "-respout", "resp.der",
        ]);
        let response = read(&ocsp.dir, "resp.der");
        *ocsp.last.lock().unwrap() = response.clone();
        response
    }
    let ocsp = Arc::new(Responder {
        dir: pki.dir.path().into(),
        signer,
        requests: AtomicUsize::new(0),
        last: Mutex::default(),
    });
    let app = axum::Router::new()
        .route("/ocsp", axum::routing::post(answer))
        .with_state(ocsp.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    ocsp
}

async fn listen() -> (tokio::net::TcpListener, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/ocsp", listener.local_addr().unwrap());
    (listener, url)
}

/// The staple an OpenSSL client that trusts the CA gets in a handshake.
async fn staple_received(pki: &Pki, acceptor: tokio_rustls::TlsAcceptor) -> Option<Vec<u8>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        acceptor.accept(socket).await.map(|_| ())
    });
    let ca = pki.file("ca.pem");
    let staple = tokio::task::spawn_blocking(move || {
        let mut connector = SslConnector::builder(SslMethod::tls_client()).unwrap();
        connector.set_ca_file(ca).unwrap();
        let mut ssl = connector.build().configure().unwrap();
        ssl.set_status_type(StatusType::OCSP).unwrap();
        let socket = std::net::TcpStream::connect(addr).unwrap();
        let tls = ssl.connect("est.example.test", socket).unwrap();
        tls.ssl().ocsp_status().map(<[u8]>::to_vec)
    })
    .await
    .unwrap();
    server.await.unwrap().unwrap();
    staple
}

#[tokio::test(flavor = "multi_thread")]
async fn the_responders_answer_is_stapled_using_the_aia_url() {
    let (listener, url) = listen().await;
    // No responder_url: the URL comes from the certificate.
    let pki = Pki::new(&format!(
        "tlsfeature=status_request\nauthorityInfoAccess=OCSP;URI:{url}"
    ));
    pki.set_status(Some('V'));
    let ocsp = serve_ocsp(&pki, listener, "ca");

    let endpoint = endpoint(&pki.tls(true, None)).unwrap();
    let refresher = endpoint.stapler.unwrap().start().await.unwrap();

    let staple = staple_received(&pki, endpoint.acceptor)
        .await
        .expect("staple");
    assert_eq!(staple, *ocsp.last.lock().unwrap());
    assert_eq!(
        OcspResponse::from_der(&staple).unwrap().status(),
        OcspResponseStatus::SUCCESSFUL
    );
    assert_eq!(ocsp.requests.load(Ordering::SeqCst), 1);
    assert!(!refresher.is_finished(), "the refresh task keeps running");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_answer_is_stapled_not_hidden() {
    let (listener, url) = listen().await;
    let pki = Pki::new("");
    pki.set_status(Some('R'));
    let ocsp = serve_ocsp(&pki, listener, "ca");

    let endpoint = endpoint(&pki.tls(true, Some(url))).unwrap();
    endpoint.stapler.unwrap().start().await.unwrap();

    let staple = staple_received(&pki, endpoint.acceptor).await;
    assert_eq!(staple.as_ref(), Some(&*ocsp.last.lock().unwrap()));
}

/// Start stapling against a responder in the given state. The first result is
/// `soft_fail = false`'s; the second is what `soft_fail = true` staples.
async fn failed_fetch(
    status: Option<char>,
    signer: &'static str,
) -> (Result<(), String>, Option<Vec<u8>>) {
    let (listener, url) = listen().await;
    let pki = Pki::new("");
    pki.set_status(status);
    // The leaf has no OCSP-signing EKU, so it may not sign responses.
    std::fs::copy(pki.file("server.key"), pki.file("leaf.key")).unwrap();
    let ocsp = serve_ocsp(&pki, listener, signer);

    let mut config = pki.tls(true, Some(url));
    config.ocsp_stapling.soft_fail = false;
    let stapler = endpoint(&config).unwrap().stapler.unwrap();
    let hard = stapler.start().await.map(|_| ()).map_err(|e| e.to_string());

    config.ocsp_stapling.soft_fail = true;
    let endpoint = endpoint(&config).unwrap();
    endpoint.stapler.unwrap().start().await.unwrap();
    assert_eq!(ocsp.requests.load(Ordering::SeqCst), 2);
    (hard, staple_received(&pki, endpoint.acceptor).await)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_response_from_an_unauthorized_signer_is_not_stapled() {
    let (hard, soft) = failed_fetch(Some('V'), "leaf").await;
    let error = hard.unwrap_err();
    assert!(error.contains("no authorized OCSP signature"), "{error}");
    assert_eq!(soft, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_answer_is_not_stapled() {
    let (hard, soft) = failed_fetch(None, "ca").await;
    let error = hard.unwrap_err();
    assert!(error.contains("does not know"), "{error}");
    assert_eq!(soft, None);
}

#[test]
fn must_staple_needs_stapling_enabled() {
    let refused = |extensions: &str| {
        let pki = Pki::new(extensions);
        match endpoint(&pki.tls(false, None)) {
            Ok(_) => false,
            Err(e) => {
                assert!(e.contains("must-staple"), "{e}");
                true
            }
        }
    };
    assert!(refused("tlsfeature=status_request"));
    assert!(refused("tlsfeature=status_request_v2,status_request"));
    // Another TLS feature, no feature, and the extension's bytes inside an
    // unrelated extension.
    assert!(!refused("tlsfeature=status_request_v2"));
    assert!(!refused(""));
    assert!(!refused(
        "1.2.3.4.5=DER:06:08:2B:06:01:05:05:07:01:18:30:03:02:01:05"
    ));
}

#[test]
fn an_acceptor_without_a_stapler_refuses_stapling() {
    let pki = Pki::new("");
    assert!(endpoint(&pki.tls(true, None)).is_ok());
    let error = build_tls_acceptor(&pki.tls(true, None), None)
        .err()
        .unwrap();
    assert!(error.to_string().contains("build_tls_endpoint"), "{error}");
}

#[test]
fn a_key_that_does_not_match_the_certificate_is_refused() {
    let pki = Pki::new("");
    let mut config = pki.tls(false, None);
    config.key_file = pki.file("ca.key");
    let error = endpoint(&config).err().unwrap();
    assert!(error.contains("server cert config"), "{error}");
}
