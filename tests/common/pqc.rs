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
        self.issue_from("ca", name, usage, true, source);
    }

    /// Issue `<name>.pem` from `<ca>.pem`, with or without a subjectAltName.
    pub fn issue_from(&self, ca: &str, name: &str, usage: &str, san: bool, source: &[&str]) {
        let san = if san {
            format!("subjectAltName=DNS:{name}.example.test,IP:127.0.0.1\n")
        } else {
            String::new()
        };
        std::fs::write(
            self.dir.path().join(format!("{name}.ext")),
            format!(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n\
                 extendedKeyUsage={usage}\n{san}\
                 subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
            ),
        )
        .unwrap();
        let ext = format!("{name}.ext");
        let out = format!("{name}.pem");
        let ca_cert = format!("{ca}.pem");
        let ca_key = format!("{ca}.key");
        let mut args = vec!["x509"];
        args.extend_from_slice(source);
        args.extend([
            "-CA", &ca_cert, "-CAkey", &ca_key, "-days", "1", "-extfile", &ext, "-out", &out,
        ]);
        openssl(self.dir.path(), &args);
    }

    /// `<name>.key` and `<name>.pem` issued by `<ca>.pem`. `algorithm` is
    /// `ML-DSA-65` or `EC` (P-256).
    #[allow(dead_code)] // not every test binary that shares this module needs it
    pub fn leaf(&self, ca: &str, name: &str, usage: &str, algorithm: &str, san: bool) {
        let key = format!("{name}.key");
        let csr = format!("{name}.csr");
        let subject = format!("/CN={name}.example.test");
        let mut args = vec!["req", "-new", "-newkey", algorithm];
        if algorithm == "EC" {
            args.extend(["-pkeyopt", "ec_paramgen_curve:P-256"]);
        }
        args.extend(["-noenc", "-keyout", &key, "-out", &csr, "-subj", &subject]);
        openssl(self.dir.path(), &args);
        self.issue_from(ca, name, usage, san, &["-req", "-in", &csr]);
    }

    /// A second, classical (EC P-256) root: `ec-ca.key` and `ec-ca.pem`, and
    /// `both-cas.pem` trusting it alongside the ML-DSA root.
    #[allow(dead_code)]
    pub fn classical_ca(&self) {
        openssl(
            self.dir.path(),
            &[
                "req",
                "-x509",
                "-newkey",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-noenc",
                "-keyout",
                "ec-ca.key",
                "-out",
                "ec-ca.pem",
                "-days",
                "2",
                "-subj",
                "/CN=Classical Test CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
        );
        let mut both = std::fs::read(self.path("ca.pem")).unwrap();
        both.extend(std::fs::read(self.path("ec-ca.pem")).unwrap());
        std::fs::write(self.path("both-cas.pem"), both).unwrap();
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
    serve_as(pki, groups, "server")
}

/// [`serve`], presenting `<identity>.pem` with `<identity>.key`.
#[allow(dead_code)]
pub fn serve_as(pki: &Pki, groups: &str, identity: &str) -> SocketAddr {
    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server()).unwrap();
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acceptor.set_groups_list(groups).unwrap();
    acceptor
        .set_certificate_chain_file(pki.path(&format!("{identity}.pem")))
        .unwrap();
    acceptor
        .set_private_key_file(pki.path(&format!("{identity}.key")), SslFiletype::PEM)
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
