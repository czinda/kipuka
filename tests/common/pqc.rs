//! A throwaway ML-DSA-65 PKI for the post-quantum-only TLS tests.
//!
//! Needs the `openssl` command from OpenSSL 3.5 or later.

use std::path::{Path, PathBuf};
use std::process::Command;

pub struct Pki {
    pub dir: tempfile::TempDir,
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
            pki.issue(name, usage, &["-in", &format!("{name}.csr")]);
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
        let mut args = vec!["x509", "-req"];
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
