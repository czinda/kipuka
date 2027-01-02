//! Renew a certificate with itself: enroll through `/simpleenroll`, then
//! authenticate `/simplereenroll` with the certificate that came back.
//!
//! The mutual-TLS rules live in the handshake, so these tests run the real
//! `kipuka` binary with a configuration file and connect to its TLS listener.
//! `extended_key_usage` decides whether the issued certificate can renew.

#[allow(dead_code)]
mod common;

use std::error::Error;
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use openssl::x509::X509;
use reqwest::StatusCode;

const SUBJECT: &str = "CN=device-01.example.com";
const TOKEN: &str = "test-admin-token";

/// A running `kipuka` process whose one CA both issues and is trusted for
/// client certificates.
struct Server {
    child: Child,
    addr: SocketAddr,
    ca_pem: Vec<u8>,
    _dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// An issued certificate with the private key of its request.
struct Issued {
    cert: X509,
    key_pem: Vec<u8>,
}

impl Issued {
    fn usages(&self) -> Vec<&'static str> {
        let text = String::from_utf8(self.cert.to_text().unwrap()).unwrap();
        let line = text
            .lines()
            .skip_while(|l| !l.contains("X509v3 Extended Key Usage"))
            .nth(1)
            .expect("issued certificate has an Extended Key Usage");
        line.trim()
            .split(", ")
            .map(|usage| match usage {
                "TLS Web Server Authentication" => "serverAuth",
                "TLS Web Client Authentication" => "clientAuth",
                other => panic!("unexpected extended key usage {other:?}"),
            })
            .collect()
    }
}

impl Server {
    /// Start kipuka with `ca` added to its `[[ca]]` table and `tail` after it.
    async fn start(ca: &str, tail: &str) -> Self {
        let pki = common::TestCa::new();
        let (cert, key) =
            common::pki::generate_server_cert("localhost", &pki.cert_pem, &pki.key_pem, 1);
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
        for (name, content) in [
            ("ca.pem", &pki.cert_pem),
            ("ca.key", &pki.key_pem),
            ("server.pem", &cert),
            ("server.key", &key),
        ] {
            std::fs::write(path(name), content).unwrap();
        }

        // The port is free when chosen but another process can take it before
        // kipuka binds, in which case kipuka exits and the next try gets another.
        for _ in 0..5 {
            let addr = std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .unwrap();
            let config = format!(
                r#"
[server]
listen_addr = "{addr}"
[tls]
enabled = true
cert_file = "{cert}"
key_file = "{key}"
ca_file = "{ca_cert}"
client_auth = "optional"
[database]
url = "sqlite://{db}?mode=rwc"
[otp]
enabled = true
[ocsp]
enabled = false
[admin]
enabled = true
auth_method = "bearer"
bearer_token = "{TOKEN}"
[[ca]]
id = "main"
is_default = true
cert_file = "{ca_cert}"
key_file = "{ca_key}"
validity_days = 30
{ca}
{tail}
"#,
                cert = path("server.pem"),
                key = path("server.key"),
                ca_cert = path("ca.pem"),
                ca_key = path("ca.key"),
                db = path("kipuka.db"),
            );
            std::fs::write(path("kipuka.toml"), config).unwrap();
            let log = std::fs::File::create(path("log")).unwrap();
            let mut child = Command::new(env!("CARGO_BIN_EXE_kipuka"))
                .args(["--config", &path("kipuka.toml")])
                .env_remove("KIPUKA_LISTEN")
                .stdout(Stdio::from(log.try_clone().unwrap()))
                .stderr(Stdio::from(log))
                .spawn()
                .unwrap();

            let deadline = Instant::now() + Duration::from_secs(30);
            while child.try_wait().unwrap().is_none() {
                if std::fs::read_to_string(path("log"))
                    .unwrap()
                    .contains("EST server listening (TLS)")
                {
                    return Self {
                        child,
                        addr,
                        ca_pem: pki.cert_pem,
                        _dir: dir,
                    };
                }
                assert!(Instant::now() < deadline, "kipuka did not start");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let log = std::fs::read_to_string(path("log")).unwrap();
            assert!(log.contains("cannot bind to"), "kipuka exited: {log}");
        }
        panic!("no free port for kipuka");
    }

    /// An HTTPS client that verifies the server and presents `identity`.
    fn client(&self, identity: Option<&Issued>) -> reqwest::ClientBuilder {
        let root = reqwest::Certificate::from_pem(&self.ca_pem).unwrap();
        let builder = reqwest::Client::builder()
            .tls_certs_only([root])
            .no_proxy()
            .timeout(Duration::from_secs(10));
        match identity {
            Some(id) => builder.identity(
                reqwest::Identity::from_pkcs8_pem(&id.cert.to_pem().unwrap(), &id.key_pem).unwrap(),
            ),
            None => builder,
        }
    }

    /// POST a request for `SUBJECT` with a new key to `operation`.
    async fn submit(
        &self,
        client: reqwest::ClientBuilder,
        operation: &str,
        otp: Option<&str>,
    ) -> Result<(StatusCode, String, Vec<u8>), reqwest::Error> {
        let (csr, key_der) = common::generate_test_csr(SUBJECT, "ec:P-256");
        let mut request = client
            .build()
            .unwrap()
            .post(format!("https://{}/.well-known/est/{operation}", self.addr))
            .header("Content-Type", "application/pkcs10")
            .body(STANDARD.encode(csr));
        if let Some(otp) = otp {
            request = request.basic_auth("device-01.example.com", Some(otp));
        }
        let response = request.send().await?;
        let key = openssl::pkey::PKey::private_key_from_der(&key_der).unwrap();
        Ok((
            response.status(),
            response.text().await?,
            key.private_key_to_pem_pkcs8().unwrap(),
        ))
    }

    /// Enroll with a new OTP on `label` (`""` or `"name/"`).
    async fn enroll(&self, label: &str) -> Issued {
        let response = self
            .client(None)
            .build()
            .unwrap()
            .post(format!("https://{}/admin/otp/generate", self.addr))
            .bearer_auth(TOKEN)
            .json(&serde_json::json!({"entity_id": "device-01.example.com"}))
            .send()
            .await
            .unwrap();
        assert!(response.status().is_success(), "{}", response.status());
        let otp: serde_json::Value = response.json().await.unwrap();
        let result = self
            .submit(
                self.client(None),
                &format!("{label}simpleenroll"),
                otp["token"].as_str(),
            )
            .await;
        issued(result.unwrap())
    }

    async fn renew(&self, label: &str, current: &Issued) -> Issued {
        let operation = format!("{label}simplereenroll");
        let result = self
            .submit(self.client(Some(current)), &operation, None)
            .await;
        issued(result.unwrap())
    }
}

fn issued((status, body, key_pem): (StatusCode, String, Vec<u8>)) -> Issued {
    assert_eq!(status, StatusCode::OK, "{body}");
    let der = STANDARD
        .decode(body.split_ascii_whitespace().collect::<String>())
        .unwrap();
    let pkcs7 = openssl::pkcs7::Pkcs7::from_der(&der).unwrap();
    let cert = pkcs7.signed().unwrap().certificates().unwrap()[0].to_owned();
    Issued { cert, key_pem }
}

/// The issued certificate renews, and so does the one it was renewed to.
#[tokio::test]
async fn certificate_with_client_auth_renews_itself() {
    let server = Server::start(r#"extended_key_usage = ["serverAuth", "clientAuth"]"#, "").await;
    let first = server.enroll("").await;
    let second = server.renew("", &first).await;
    let third = server.renew("", &second).await;
    for cert in [&first, &second, &third] {
        assert_eq!(cert.usages(), ["serverAuth", "clientAuth"]);
    }
    assert_ne!(
        first.cert.serial_number().to_bn().unwrap(),
        second.cert.serial_number().to_bn().unwrap()
    );
}

/// The default is unchanged: `serverAuth` only, refused in the handshake.
#[tokio::test]
async fn default_certificate_is_server_auth_only_and_cannot_renew() {
    let server = Server::start("", "").await;
    let current = server.enroll("").await;
    assert_eq!(current.usages(), ["serverAuth"]);

    // In TLS 1.2 the alert arrives during the handshake, so the client always
    // reports it; in TLS 1.3 it can lose a race with the closing connection.
    let tls12 = |identity| {
        server
            .client(identity)
            .tls_version_max(reqwest::tls::Version::TLS_1_2)
    };
    let error = server
        .submit(tls12(Some(&current)), "simplereenroll", None)
        .await
        .expect_err("a serverAuth-only client certificate must be refused");
    let mut chain = String::new();
    let mut source: Option<&dyn Error> = Some(&error);
    while let Some(e) = source {
        chain.push_str(&format!("{e}: "));
        source = e.source();
    }
    assert!(chain.contains("unsupported certificate"), "{chain}");

    // The same connection without the certificate reaches the route.
    let (status, ..) = server
        .submit(tls12(None), "simplereenroll", None)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// A label's list replaces the CA's, for that label only.
#[tokio::test]
async fn label_usage_overrides_the_ca() {
    let server = Server::start(
        "",
        "[[est.label]]\nname = \"devices\"\nextended_key_usage = [\"clientAuth\"]",
    )
    .await;
    let current = server.enroll("devices/").await;
    assert_eq!(current.usages(), ["clientAuth"]);
    assert_eq!(
        server.renew("devices/", &current).await.usages(),
        ["clientAuth"]
    );
    assert_eq!(server.enroll("").await.usages(), ["serverAuth"]);
    // The route renewed through decides the usage, not the old certificate.
    assert_eq!(server.renew("", &current).await.usages(), ["serverAuth"]);
}
