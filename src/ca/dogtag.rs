//! TLS settings for the Dogtag clients, taken from the server configuration.

use std::sync::Arc;

use kipuka_dogtag::DogtagTls;
use kipuka_hsm::{HsmContext, Pkcs11SigningKey};
use rustls::pki_types::{CertificateDer, pem::PemObject};

use crate::config::Config;
use crate::error::KipukaError;

/// Apply `tls.pqc_only` to the Dogtag clients and, when `agent_key_file` is a
/// `pkcs11:` URI, load that key's signer from the configured token.
///
/// The token key is checked against `agent_cert_file` here, so a wrong or
/// missing key fails startup.
pub fn dogtag_tls(
    config: &Config,
    hsm: Option<&Arc<HsmContext>>,
) -> Result<DogtagTls, KipukaError> {
    let mut tls = DogtagTls {
        pqc_only: config.tls.pqc_only,
        agent_key: None,
    };
    let Some(dogtag) = config
        .dogtag
        .as_ref()
        .filter(|d| !d.skip_mtls && d.agent_key_file.starts_with("pkcs11:"))
    else {
        return Ok(tls);
    };

    let error = |e: String| KipukaError::Tls(format!("Dogtag agent key: {e}"));
    let hsm = hsm.ok_or_else(|| {
        error("agent_key_file is a pkcs11: URI but [hsm] is not configured".into())
    })?;
    let certificate = CertificateDer::from_pem_file(&dogtag.agent_cert_file)
        .map_err(|e| error(format!("{}: {e}", dogtag.agent_cert_file)))?;
    let key = Pkcs11SigningKey::from_uri(Arc::clone(hsm), &dogtag.agent_key_file, &certificate)
        .map_err(|e| error(e.to_string()))?;
    tls.agent_key = Some(Arc::new(key));
    Ok(tls)
}
