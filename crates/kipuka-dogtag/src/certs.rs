//! Certificate retrieval, listing, and revocation via Dogtag CA REST API.
//!
//! Provides operations against the `certs` and `agent/certs` resources of
//! `/ca/v2` (v1: `/ca/rest`) for certificate lifecycle management.

use serde::{Deserialize, Deserializer, Serialize};
use tracing::debug;

use crate::client::DogtagClient;
use crate::{DogtagError, DogtagResult};

/// Information about an issued certificate.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CertInfo {
    /// Certificate serial number (hex string).
    #[serde(alias = "id")]
    pub id: String,
    /// Subject DN of the certificate.
    #[serde(default)]
    pub subject_d_n: Option<String>,
    /// Issuer DN.
    #[serde(default)]
    pub issuer_d_n: Option<String>,
    /// Certificate status (e.g., "VALID", "REVOKED", "EXPIRED").
    #[serde(default)]
    pub status: Option<String>,
    /// Not-before date: text from a single retrieval, milliseconds since the
    /// epoch from a listing.
    #[serde(default, alias = "NotBefore", deserialize_with = "date")]
    pub not_valid_before: Option<String>,
    /// Not-after date, in the same forms as the not-before date.
    #[serde(default, alias = "NotAfter", deserialize_with = "date")]
    pub not_valid_after: Option<String>,
    /// Base64-encoded certificate (if requested via full retrieval).
    #[serde(default)]
    pub encoded: Option<String>,
}

/// Dogtag writes dates as text or as a number depending on the resource.
fn date<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    Ok(
        match Option::<serde_json::Value>::deserialize(deserializer)? {
            Some(serde_json::Value::String(text)) => Some(text),
            Some(serde_json::Value::Number(millis)) => Some(millis.to_string()),
            _ => None,
        },
    )
}

/// Filter parameters for certificate listing.
#[derive(Debug, Default, Serialize)]
pub struct CertFilter {
    /// Filter by subject DN substring.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Filter by certificate status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Maximum number of results.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    /// Starting index for pagination.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<u32>,
}

/// Revocation reason codes per RFC 5280 S5.3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RevocationReason {
    /// The private key has been compromised.
    KeyCompromise,
    /// The CA's private key has been compromised.
    CaCompromise,
    /// The certificate holder's affiliation has changed.
    AffiliationChanged,
    /// The certificate has been superseded by a new one.
    Superseded,
    /// The certificate is no longer needed.
    CessationOfOperation,
    /// The certificate is temporarily on hold.
    CertificateHold,
    /// Remove a certificate from hold.
    RemoveFromCrl,
    /// The certificate holder's privileges have been withdrawn.
    PrivilegeWithdrawn,
    /// The attribute authority has been compromised.
    AaCompromise,
    /// Unspecified reason.
    Unspecified,
}

impl RevocationReason {
    /// The name Dogtag knows the reason by.
    fn label(self) -> &'static str {
        match self {
            Self::Unspecified => "Unspecified",
            Self::KeyCompromise => "Key_Compromise",
            Self::CaCompromise => "CA_Compromise",
            Self::AffiliationChanged => "Affiliation_Changed",
            Self::Superseded => "Superseded",
            Self::CessationOfOperation => "Cessation_of_Operation",
            Self::CertificateHold => "Certificate_Hold",
            Self::RemoveFromCrl => "Remove_from_CRL",
            Self::PrivilegeWithdrawn => "Privilege_Withdrawn",
            Self::AaCompromise => "AA_Compromise",
        }
    }
}

/// Revocation request body.
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct RevokeRequest {
    reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<i64>,
}

/// The part of an agent's certificate review that revocation needs.
#[derive(Deserialize)]
struct CertReview {
    /// Absent when the CA has nonces disabled.
    #[serde(default, rename = "Nonce")]
    nonce: Option<i64>,
}

/// Response from certificate listing.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CertListResponse {
    #[serde(default, alias = "entries")]
    entries: Vec<CertInfo>,
}

impl DogtagClient {
    /// Retrieve a single certificate by serial number.
    ///
    /// Sends `GET /ca/v2/certs/{serial}` (v1: `/ca/rest/...`). The serial number should be
    /// the hex-encoded certificate serial (e.g., "0x1" or "1").
    pub async fn get_certificate(&self, serial: &str) -> DogtagResult<CertInfo> {
        debug!(serial, "Fetching certificate");
        let path = self.ca_path(&format!("certs/{serial}")).await?;
        let resp = self.get(&path).await?;
        Self::json_response(resp).await
    }

    /// Revoke a certificate by serial number.
    ///
    /// Reviews the certificate (`GET /ca/v2/agent/certs/{serial}`, v1:
    /// `/ca/rest/...`) for a nonce, then posts it with the reason to
    /// `.../revoke` in the same session. Requires agent-level authentication (mTLS with
    /// an agent certificate).
    ///
    /// The revocation reason code follows RFC 5280 S5.3.1.
    pub async fn revoke_certificate(
        &self,
        serial: &str,
        reason: RevocationReason,
    ) -> DogtagResult<()> {
        debug!(serial, reason = ?reason, "Revoking certificate");

        self.ca_login().await?;
        let path = self.ca_path(&format!("agent/certs/{serial}")).await?;
        let review: CertReview = Self::json_response(self.get(&path).await?).await?;

        let body = RevokeRequest {
            reason: reason.label(),
            nonce: review.nonce,
        };

        let resp = self.post_json(&format!("{path}/revoke"), &body).await?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = crate::bounded_text(resp).await?;
            return Err(DogtagError::ApiError { status, body });
        }

        Ok(())
    }

    /// List certificates matching the given filter.
    ///
    /// Sends `GET /ca/v2/certs` (v1: `/ca/rest/certs`) with query parameters derived from the
    /// [`CertFilter`]. Supports pagination via `start` and `size` fields.
    pub async fn list_certificates(&self, filter: CertFilter) -> DogtagResult<Vec<CertInfo>> {
        debug!(?filter, "Listing certificates");

        // Build query string manually since GET doesn't use post_json.
        let mut query_parts = Vec::new();
        if let Some(ref subject) = filter.subject {
            query_parts.push(format!("subject={subject}"));
        }
        if let Some(ref status) = filter.status {
            query_parts.push(format!("status={status}"));
        }
        if let Some(size) = filter.size {
            query_parts.push(format!("size={size}"));
        }
        if let Some(start) = filter.start {
            query_parts.push(format!("start={start}"));
        }

        let resource = if query_parts.is_empty() {
            "certs".to_owned()
        } else {
            format!("certs?{}", query_parts.join("&"))
        };
        let path = self.ca_path(&resource).await?;

        let resp = self.get(&path).await?;
        let list: CertListResponse = Self::json_response(resp).await?;
        Ok(list.entries)
    }
}
