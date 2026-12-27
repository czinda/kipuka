//! A throwaway ML-DSA-65 PKI for the post-quantum-only TLS tests.
//!
//! Needs the `openssl` command from OpenSSL 3.5 or later; tests skip without it.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use openssl::ssl::{SslAcceptor, SslFiletype, SslMethod, SslVerifyMode, SslVersion};

pub struct Pki {
    pub dir: tempfile::TempDir,
}

/// Whether OpenSSL has ML-DSA; says why a test is skipping if not.
#[allow(dead_code)] // the token test is opted into, so it does not skip
pub fn available() -> bool {
    let algorithms = Command::new("openssl")
        .args(["list", "-signature-algorithms"])
        .output()
        .unwrap();
    let available = String::from_utf8_lossy(&algorithms.stdout).contains("ML-DSA-65");
    if !available {
        eprintln!("SKIP: post-quantum TLS requires OpenSSL 3.5+");
    }
    available
}

pub fn openssl(dir: &Path, args: &[&str]) {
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

impl Pki {
    /// `ca.pem`, plus `server` and `client` key/certificate pairs.
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        openssl(
            path,
            &[
                "req",
                "-x509",
                "-newkey",
                "ML-DSA-65",
                "-noenc",
                "-keyout",
                "ca.key",
                "-out",
                "ca.pem",
                "-days",
                "2",
                "-subj",
                "/CN=PQC Test CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
        );
        let pki = Self { dir };
        for (name, usage) in [("server", "serverAuth"), ("client", "clientAuth")] {
            openssl(
                pki.dir.path(),
                &[
                    "req",
                    "-new",
                    "-newkey",
                    "ML-DSA-65",
                    "-noenc",
                    "-keyout",
                    &format!("{name}.key"),
                    "-out",
                    &format!("{name}.csr"),
                    "-subj",
                    &format!("/CN={name}.example.test"),
                ],
            );
            pki.issue(name, usage, &["-req", "-in", &format!("{name}.csr")]);
        }
        pki
    }

    /// Issue `<name>.pem` from the CA; `source` selects the request or key.
    pub fn issue(&self, name: &str, usage: &str, source: &[&str]) {
        std::fs::write(
            self.dir.path().join(format!("{name}.ext")),
            format!(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
                 extendedKeyUsage={usage}\nsubjectAltName=DNS:{name}.example.test,IP:127.0.0.1\n\
                 subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
            ),
        )
        .unwrap();
        let ext = format!("{name}.ext");
        let out = format!("{name}.pem");
        let mut args = vec!["x509"];
        args.extend_from_slice(source);
        args.extend([
            "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "1", "-extfile", &ext, "-out", &out,
        ]);
        openssl(self.dir.path(), &args);
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn file(&self, name: &str) -> String {
        self.path(name).to_str().unwrap().into()
    }
}

/// An OpenSSL HTTPS server answering 200. It negotiates only `groups` and
/// requires a client certificate from the CA.
#[allow(dead_code)] // not every test binary that shares this module serves
pub fn serve(pki: &Pki, groups: &str) -> SocketAddr {
    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).unwrap();
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acceptor.set_groups_list(groups).unwrap();
    acceptor
        .set_certificate_chain_file(pki.path("server.pem"))
        .unwrap();
    acceptor
        .set_private_key_file(pki.path("server.key"), SslFiletype::PEM)
        .unwrap();
    acceptor.set_ca_file(pki.path("ca.pem")).unwrap();
    acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    let acceptor = acceptor.build();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for socket in listener.incoming() {
            let Ok(mut tls) = acceptor.accept(socket.unwrap()) else {
                continue;
            };
            let mut request = [0u8; 4096];
            if tls.read(&mut request).is_ok_and(|read| read > 0) {
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                );
                let _ = tls.shutdown();
            }
        }
    });
    addr
}
