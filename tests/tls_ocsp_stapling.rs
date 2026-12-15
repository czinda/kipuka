//! Must-staple detection (RFC 7633) and the OCSP stapling path (RFC 6066 §8).
//!
//! `kipuka::tls::must_staple_requirement` gates OCSP stapling: a server
//! whose own TLS certificate asserts must-staple has to produce a stapled
//! response on every handshake, so a wrong answer either refuses to start
//! a working server or serves a certificate clients will reject.
//!
//! The detection cases pin the two mistakes a byte-pattern search makes —
//! reading the OID out of an unrelated extension's value, and ignoring the
//! extension's own value — against certificates built by OpenSSL.  The
//! remaining cases pin the startup gate and prove a published response
//! reaches the client in the handshake, not merely a cache beside it.

use std::process::Command;

use kipuka::tls::{MustStaple, must_staple_requirement};

/// The TLS Feature OID followed by `SEQUENCE { INTEGER 5 }`, as DER —
/// the exact byte run a scan of the whole certificate looks for.
const MUST_STAPLE_OID_AND_VALUE_DER: &[u8] = &[
    0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x18, // OID 1.3.6.1.5.5.7.1.24
    0x30, 0x03, 0x02, 0x01, 0x05, // SEQUENCE { INTEGER 5 }
];

/// A CA that signs the leaves below, kept alive for the test's duration.
struct TestCa {
    dir: tempfile::TempDir,
}

/// A leaf certificate and the key material behind it, on disk.
struct Leaf {
    dir: tempfile::TempDir,
    der: Vec<u8>,
}

impl Leaf {
    fn cert_file(&self) -> String {
        file(&self.dir, "leaf.pem")
    }

    fn key_file(&self) -> String {
        file(&self.dir, "leaf.key")
    }
}

impl TestCa {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        run(
            "openssl",
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                &file(&dir, "ca.key"),
                "-out",
                &file(&dir, "ca.pem"),
                "-days",
                "2",
                "-subj",
                "/CN=Must-Staple Test CA",
            ],
        );
        Self { dir }
    }

    fn cert_file(&self) -> String {
        file(&self.dir, "ca.pem")
    }

    /// Issue a leaf carrying `extensions` (OpenSSL `-extfile` syntax, one
    /// directive per line).
    fn leaf_with(&self, extensions: &str) -> Leaf {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(
            dir.path().join("leaf.ext"),
            format!(
                "basicConstraints=CA:FALSE\nsubjectAltName=DNS:leaf.example.test\n{extensions}\n"
            ),
        )
        .expect("write extfile");

        run(
            "openssl",
            &[
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                &file(&dir, "leaf.key"),
                "-out",
                &file(&dir, "leaf.csr"),
                "-subj",
                "/CN=leaf.example.test",
            ],
        );
        run(
            "openssl",
            &[
                "x509",
                "-req",
                "-in",
                &file(&dir, "leaf.csr"),
                "-CA",
                &self.cert_file(),
                "-CAkey",
                &file(&self.dir, "ca.key"),
                "-CAcreateserial",
                "-days",
                "2",
                "-extfile",
                &file(&dir, "leaf.ext"),
                "-out",
                &file(&dir, "leaf.pem"),
            ],
        );
        run(
            "openssl",
            &[
                "x509",
                "-in",
                &file(&dir, "leaf.pem"),
                "-outform",
                "DER",
                "-out",
                &file(&dir, "leaf.der"),
            ],
        );

        let der = std::fs::read(dir.path().join("leaf.der")).expect("read leaf");
        Leaf { dir, der }
    }
}

fn file(dir: &tempfile::TempDir, name: &str) -> String {
    dir.path()
        .join(name)
        .to_str()
        .expect("temp path is UTF-8")
        .to_owned()
}

fn run(program: &str, args: &[&str]) {
    let output = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {program}: {e}"));
    assert!(
        output.status.success(),
        "{program} {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_tls_feature_extension_listing_status_request_requires_stapling() {
    let ca = TestCa::new();
    let leaf = ca.leaf_with("tlsfeature=status_request").der;

    assert_eq!(
        must_staple_requirement(&leaf).expect("leaf parses"),
        MustStaple::Required,
    );
}

#[test]
fn a_leaf_without_the_extension_does_not_require_stapling() {
    let ca = TestCa::new();
    let leaf = ca.leaf_with("keyUsage=digitalSignature").der;

    assert_eq!(
        must_staple_requirement(&leaf).expect("leaf parses"),
        MustStaple::NotRequired,
    );
}

#[test]
fn a_tls_feature_extension_without_status_request_does_not_require_stapling() {
    let ca = TestCa::new();
    // status_request_v2(17) is a different TLS feature; RFC 7633 §4.1
    // ties the stapling obligation to status_request(5) alone, so a
    // detector that only looks for the extension's OID gets this wrong.
    let leaf = ca.leaf_with("tlsfeature=status_request_v2").der;

    let oid_der = &MUST_STAPLE_OID_AND_VALUE_DER[..10];
    assert!(
        leaf.windows(oid_der.len()).any(|w| w == oid_der),
        "this leaf must still contain the TLS Feature OID, or it does not \
         test what it claims to"
    );
    assert_eq!(
        must_staple_requirement(&leaf).expect("leaf parses"),
        MustStaple::NotRequired,
    );
}

#[test]
fn the_oid_inside_an_unrelated_extension_value_does_not_require_stapling() {
    let ca = TestCa::new();
    // An extension whose *value* happens to hold the must-staple OID and
    // its DER value — the shape a byte scan of the whole certificate
    // cannot tell apart from the real extension.
    let hex = MUST_STAPLE_OID_AND_VALUE_DER
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let leaf = ca.leaf_with(&format!("1.2.3.4.5=DER:{hex}")).der;

    assert!(
        leaf.windows(MUST_STAPLE_OID_AND_VALUE_DER.len())
            .any(|w| w == MUST_STAPLE_OID_AND_VALUE_DER),
        "this leaf must contain the full byte run, or it does not test \
         what it claims to"
    );
    assert_eq!(
        must_staple_requirement(&leaf).expect("leaf parses"),
        MustStaple::NotRequired,
        "the OID appeared only inside another extension's value"
    );
}

// ── Startup gate and handshake delivery ─────────────────────────────────────

use std::sync::{Arc, Mutex};

use kipuka::config::TlsConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

/// Install the provider the server uses, so the two agree on ciphersuites.
fn install_provider() {
    // Mirrors main.rs; see the note there on the rustls 0.23.48 deprecation.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn tls_config(ca: &TestCa, leaf: &Leaf, stapling: bool) -> TlsConfig {
    let mut config = TlsConfig {
        cert_file: leaf.cert_file(),
        key_file: leaf.key_file(),
        ca_file: ca.cert_file(),
        client_auth: kipuka::config::ClientAuthMode::None,
        ..Default::default()
    };
    config.ocsp_stapling.enabled = stapling;
    // Point at a responder that does not exist: these cases never reach a
    // fetch, and one that tried would otherwise leave the sandbox.
    config.ocsp_stapling.responder_url = Some("http://127.0.0.1:1/ocsp".into());
    config
}

#[test]
fn a_must_staple_certificate_without_stapling_refuses_to_start() {
    install_provider();
    let ca = TestCa::new();
    let leaf = ca.leaf_with("tlsfeature=status_request");

    let message = match kipuka::tls::build_tls_endpoint(&tls_config(&ca, &leaf, false), None) {
        Ok(_) => panic!("a must-staple certificate with stapling off must not start"),
        Err(e) => e.to_string(),
    };
    assert!(
        message.contains("must-staple") && message.contains("ocsp_stapling"),
        "the error must name both the certificate's demand and the disabled \
         setting, got: {message}"
    );
}

#[test]
fn a_must_staple_certificate_with_stapling_enabled_starts() {
    install_provider();
    let ca = TestCa::new();
    let leaf = ca.leaf_with("tlsfeature=status_request");

    let endpoint = kipuka::tls::build_tls_endpoint(&tls_config(&ca, &leaf, true), None)
        .expect("must-staple with stapling enabled is a valid configuration");
    assert!(
        endpoint.stapler.is_some(),
        "enabling stapling must produce a stapler to run"
    );
}

#[test]
fn an_ordinary_certificate_starts_without_stapling() {
    install_provider();
    let ca = TestCa::new();
    let leaf = ca.leaf_with("keyUsage=digitalSignature");

    let endpoint = kipuka::tls::build_tls_endpoint(&tls_config(&ca, &leaf, false), None)
        .expect("a plain certificate with stapling off is the common case");
    assert!(endpoint.stapler.is_none());
    assert!(endpoint.resolver.stapled_response().is_none());
}

#[test]
fn build_tls_acceptor_refuses_a_configuration_it_cannot_staple() {
    install_provider();
    let ca = TestCa::new();
    let leaf = ca.leaf_with("keyUsage=digitalSignature");

    // This entry point returns no stapler, so it must not quietly accept a
    // configuration that asks for one — that silence is the defect #12
    // described.
    let message = match kipuka::tls::build_tls_acceptor(&tls_config(&ca, &leaf, true), None) {
        Ok(_) => panic!("stapling needs build_tls_endpoint"),
        Err(e) => e.to_string(),
    };
    assert!(
        message.contains("build_tls_endpoint"),
        "the error must say which entry point to use, got: {message}"
    );
}

/// A client verifier that accepts any certificate and records the stapled
/// OCSP response rustls handed it.
#[derive(Debug)]
struct RecordingVerifier {
    ocsp: Mutex<Option<Vec<u8>>>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.ocsp.lock().unwrap() = Some(ocsp_response.to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // Mirrors main.rs; see the note there on the rustls 0.23.48
        // deprecation of this provider.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Hand `staple` to the resolver, complete one handshake, and return the
/// OCSP bytes the client was given.
async fn staple_seen_by_client(stapling: bool, staple: Option<Vec<u8>>) -> Option<Vec<u8>> {
    use tokio::io::AsyncWriteExt;

    install_provider();
    let ca = TestCa::new();
    let leaf = ca.leaf_with("keyUsage=digitalSignature");
    let endpoint = kipuka::tls::build_tls_endpoint(&tls_config(&ca, &leaf, stapling), None)
        .expect("endpoint builds");
    endpoint.resolver.set_ocsp(staple);

    let acceptor = endpoint.acceptor;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(socket).await.unwrap();
        stream.write_all(b"ok").await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let verifier = Arc::new(RecordingVerifier {
        ocsp: Mutex::new(None),
    });
    let client_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&verifier) as Arc<dyn ServerCertVerifier>)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let socket = tokio::net::TcpStream::connect(address).await.unwrap();
    let name = ServerName::try_from("leaf.example.test").unwrap();
    let mut stream = connector.connect(name, socket).await.expect("handshake");
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    server.await.unwrap();

    let seen = verifier.ocsp.lock().unwrap().clone();
    seen.filter(|bytes| !bytes.is_empty())
}

#[tokio::test]
async fn a_published_response_reaches_the_client_in_the_handshake() {
    // Not a real OCSPResponse: this test is about the transport, and
    // RecordingVerifier is what inspects the bytes, not a parser.
    let staple = b"stapled-ocsp-response-bytes".to_vec();

    let seen = staple_seen_by_client(true, Some(staple.clone())).await;

    assert_eq!(
        seen.as_deref(),
        Some(staple.as_slice()),
        "rustls must carry the resolver's staple into the handshake"
    );
}

#[tokio::test]
async fn a_handshake_carries_no_staple_until_one_is_published() {
    let seen = staple_seen_by_client(true, None).await;

    assert_eq!(seen, None, "no response published, so none stapled");
}

// ── AIA responder discovery (RFC 5280 §4.2.2.1) ─────────────────────────────

#[test]
fn the_responder_url_is_read_from_the_aia_extension() {
    let ca = TestCa::new();
    let leaf = ca.leaf_with("authorityInfoAccess=OCSP;URI:http://ocsp.example.test/responder");

    // The stapler falls back to this when [tls.ocsp_stapling].responder_url
    // is unset; before #12 the fallback returned None unconditionally, so a
    // certificate that named its own responder could not be stapled at all.
    assert_eq!(
        kipuka::ocsp::responder_url_from_certificate(&leaf.der).as_deref(),
        Some("http://ocsp.example.test/responder"),
    );
}

#[test]
fn a_certificate_with_no_aia_names_no_responder() {
    let ca = TestCa::new();
    let leaf = ca.leaf_with("keyUsage=digitalSignature");

    assert_eq!(
        kipuka::ocsp::responder_url_from_certificate(&leaf.der),
        None,
    );
}

#[test]
fn an_aia_extension_without_an_ocsp_entry_names_no_responder() {
    let ca = TestCa::new();
    // caIssuers is the other access method RFC 5280 defines for AIA; it
    // points at the issuer's certificate, not at a responder.
    let leaf = ca.leaf_with("authorityInfoAccess=caIssuers;URI:http://pki.example.test/ca.crt");

    assert_eq!(
        kipuka::ocsp::responder_url_from_certificate(&leaf.der),
        None,
    );
}

#[test]
fn a_certificate_and_key_that_do_not_match_are_refused_at_startup() {
    install_provider();
    let ca = TestCa::new();
    let leaf = ca.leaf_with("keyUsage=digitalSignature");
    let other = ca.leaf_with("keyUsage=digitalSignature");

    // Moving the software key path onto a resolver gave up the pair check
    // `with_single_cert` used to make; without it this mismatch would
    // surface only as a failed handshake.
    let mut config = tls_config(&ca, &leaf, false);
    config.key_file = other.key_file();

    let message = match kipuka::tls::build_tls_endpoint(&config, None) {
        Ok(_) => panic!("a certificate and key that do not match must not start"),
        Err(e) => e.to_string(),
    };
    assert!(
        message.contains("do not match"),
        "unexpected error: {message}"
    );
}
