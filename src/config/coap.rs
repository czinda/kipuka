//! CoAP transport configuration (RFC 9148).
//!
//! The `[coap]` section enables EST over CoAP with DTLS for
//! constrained device enrollment.  When enabled, the server
//! listens on a UDP port (default 5684 for DTLS) in addition
//! to the primary HTTP/TLS listener.

use serde::Deserialize;

/// `[coap]` section — CoAP transport for constrained devices.
///
/// ```toml
/// [coap]
/// enabled = true
/// listen_addr = "0.0.0.0:5684"
/// block_size = 512
/// max_payload = 65536
/// session_timeout_secs = 300
/// max_sessions = 1024
/// ```
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoapConfig {
    /// Enable the CoAP transport listener.
    #[serde(default)]
    pub enabled: bool,

    /// UDP listen address for CoAP/DTLS.
    #[serde(default = "default_coap_listen_addr")]
    pub listen_addr: String,

    /// Removed: DTLS is unconditional on the CoAP listener.
    ///
    /// The key was defined and defaulted to `true` but never read, so setting
    /// it `false` did not produce a plaintext listener — it produced a DTLS
    /// one, silently. `validate()` rejects it by name rather than letting
    /// serde report an unknown field, so an operator who set it `false` and
    /// believed it learns that it never had that effect. Drop this sink after
    /// one release.
    #[serde(default)]
    pub dtls_enabled: Option<bool>,

    /// CoAP block-wise transfer size in bytes (64, 128, 256, 512, 1024).
    #[serde(default = "default_block_size")]
    pub block_size: u16,

    /// Maximum reassembled payload size in bytes.
    #[serde(default = "default_max_payload")]
    pub max_payload: usize,

    /// DTLS session timeout for constrained device resumption.
    #[serde(default = "default_session_timeout_secs")]
    pub session_timeout_secs: u64,

    /// Maximum number of concurrent DTLS sessions.
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
}

fn default_coap_listen_addr() -> String {
    "0.0.0.0:5684".to_string()
}

fn default_block_size() -> u16 {
    512
}

fn default_max_payload() -> usize {
    65536
}

fn default_session_timeout_secs() -> u64 {
    300
}

fn default_max_sessions() -> usize {
    1024
}

impl Default for CoapConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: default_coap_listen_addr(),
            dtls_enabled: None,
            block_size: default_block_size(),
            max_payload: default_max_payload(),
            session_timeout_secs: default_session_timeout_secs(),
            max_sessions: default_max_sessions(),
        }
    }
}

impl CoapConfig {
    /// Validate CoAP configuration constraints.
    pub fn validate(&self) -> Result<(), String> {
        const VALID_BLOCK_SIZES: &[u16] = &[16, 32, 64, 128, 256, 512, 1024];
        if !VALID_BLOCK_SIZES.contains(&self.block_size) {
            return Err(format!(
                "[coap].block_size must be one of {:?}, got {}",
                VALID_BLOCK_SIZES, self.block_size
            ));
        }

        if self.max_payload == 0 {
            return Err("[coap].max_payload must be greater than 0".into());
        }

        // Removed key. It never gated anything: the CoAP listener is bound by
        // `CoapDtlsServer::bind`, which requires a certificate, a key and a CA
        // bundle, verifies the peer certificate, and refuses to encrypt before
        // the handshake completes. There is no plaintext datapath to toggle.
        if let Some(requested) = self.dtls_enabled {
            return Err(format!(
                "[coap].dtls_enabled has been removed (it was set to {requested}); \
                 DTLS is unconditional on the CoAP listener and this key was never \
                 read, so setting it false did not disable DTLS. Remove the key."
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(toml_src: &str) -> CoapConfig {
        toml::from_str(toml_src).expect("CoapConfig parses")
    }

    #[test]
    fn default_config_is_valid() {
        CoapConfig::default()
            .validate()
            .expect("the default CoAP config must validate");
    }

    #[test]
    fn a_config_without_the_removed_key_is_valid() {
        parse("enabled = true\nblock_size = 256\n")
            .validate()
            .expect("a config that does not mention dtls_enabled must validate");
    }

    /// Both values are rejected, and `false` is the one that matters: an
    /// operator who set it believed they had a plaintext listener.
    #[test]
    fn the_removed_key_is_rejected_by_name_whichever_value_it_carries() {
        for value in [true, false] {
            let err = parse(&format!("enabled = true\ndtls_enabled = {value}\n"))
                .validate()
                .expect_err("dtls_enabled must be rejected");
            assert!(
                err.contains("dtls_enabled"),
                "the error must name the removed key, got: {err}"
            );
            assert!(
                err.contains(&value.to_string()),
                "the error must repeat the value that was set, got: {err}"
            );
            assert!(
                err.contains("never"),
                "the error must say the key was never read, got: {err}"
            );
        }
    }

    #[test]
    fn surviving_controls_still_validate() {
        let err = parse("enabled = true\nblock_size = 500\n")
            .validate()
            .expect_err("an invalid block size must still be rejected");
        assert!(err.contains("block_size"), "got: {err}");

        let err = parse("enabled = true\nmax_payload = 0\n")
            .validate()
            .expect_err("a zero max_payload must still be rejected");
        assert!(err.contains("max_payload"), "got: {err}");
    }
}
