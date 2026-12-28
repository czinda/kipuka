//! Enrollment profile operations via Dogtag CA REST API.
//!
//! Provides profile enumeration and constraint extraction from
//! `/ca/v2/profiles` (v1: `/ca/rest/profiles`). Profile constraints are used by kipuka's
//! `/csrattrs` endpoint to derive CSR attribute hints per RFC 7030 S4.5.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer};
use tracing::debug;

use crate::DogtagResult;
use crate::client::DogtagClient;

/// Summary information about an enrollment profile.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ProfileInfo {
    /// Profile identifier (e.g., "caServerCert").
    #[serde(alias = "profileId")]
    pub profile_id: String,
    /// Human-readable profile name.
    #[serde(default, alias = "profileName")]
    pub name: Option<String>,
    /// Profile description.
    #[serde(default, alias = "profileDescription")]
    pub description: Option<String>,
    /// Whether the profile is enabled.
    #[serde(default, alias = "profileEnable")]
    pub enabled: Option<bool>,
    /// Whether the profile is visible to end entities.
    #[serde(default, alias = "profileVisible")]
    pub visible: Option<bool>,
}

/// Detailed profile definition including inputs, outputs, and policy sets.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ProfileDetail {
    /// Profile identifier.
    #[serde(alias = "id")]
    pub profile_id: String,
    /// Human-readable name.
    #[serde(default, alias = "name")]
    pub name: Option<String>,
    /// Profile description.
    #[serde(default, alias = "description")]
    pub description: Option<String>,
    /// Whether the profile is enabled.
    #[serde(default, alias = "enabled")]
    pub enabled: Option<bool>,
    /// Policy set constraints defining the certificate structure.
    #[serde(default, alias = "policySets", deserialize_with = "policy_sets")]
    pub policy_sets: Vec<PolicySet>,
}

/// A named group of policies within a profile.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PolicySet {
    /// Policy set identifier.
    #[serde(default)]
    pub id: Option<String>,
    /// Individual policies in this set.
    #[serde(default, alias = "policies")]
    pub policies: Vec<Policy>,
}

/// A single profile policy (constraint or default).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Policy {
    /// Policy identifier.
    #[serde(default, alias = "id")]
    pub id: Option<String>,
    /// Constraint definition.
    #[serde(default, alias = "constraint")]
    pub constraint: Option<Constraint>,
    /// Default values.
    #[serde(default, alias = "def", deserialize_with = "one_or_many")]
    pub defaults: Vec<PolicyDefault>,
}

/// A constraint within a profile policy.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Constraint {
    /// Constraint class (e.g., "keyConstraintImpl").
    #[serde(default, alias = "classId")]
    pub class_id: Option<String>,
    /// Constraint parameters.
    #[serde(default, alias = "constraints")]
    pub params: Vec<ConstraintParam>,
}

/// A single constraint parameter (name-value pair).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ConstraintParam {
    /// Parameter name (e.g., "keyType", "keyParameters").
    #[serde(alias = "name")]
    pub name: String,
    /// Parameter value.
    #[serde(default, alias = "value")]
    pub value: Option<String>,
}

/// Default value within a policy.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PolicyDefault {
    /// Default class (e.g., "keyUsageExtDefaultImpl").
    #[serde(default, alias = "classId")]
    pub class_id: Option<String>,
    /// Default parameters.
    #[serde(default, alias = "params")]
    pub params: Vec<ConstraintParam>,
}

/// Dogtag maps each set's name to its policies.
fn policy_sets<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<PolicySet>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Sets {
        ByName(BTreeMap<String, Vec<Policy>>),
        List(Vec<PolicySet>),
    }
    Ok(match Sets::deserialize(deserializer)? {
        Sets::ByName(sets) => sets
            .into_iter()
            .map(|(id, policies)| PolicySet {
                id: Some(id),
                policies,
            })
            .collect(),
        Sets::List(sets) => sets,
    })
}

/// Dogtag gives a policy one default, as `def`.
fn one_or_many<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<PolicyDefault>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Defaults {
        Many(Vec<PolicyDefault>),
        One(Box<PolicyDefault>),
    }
    Ok(match Defaults::deserialize(deserializer)? {
        Defaults::Many(defaults) => defaults,
        Defaults::One(default) => vec![*default],
    })
}

/// Extracted constraints from a profile, suitable for deriving CSR attributes.
///
/// Used by kipuka's `/csrattrs` endpoint to tell EST clients what to
/// include in their certificate signing requests.
#[derive(Debug, Clone, Default)]
pub struct ProfileConstraints {
    /// Allowed key types (e.g., "RSA", "EC", "ML-DSA").
    pub key_types: Vec<String>,
    /// Allowed key sizes or named curves (e.g., "2048", "P-256", "ML-DSA-65").
    pub key_parameters: Vec<String>,
    /// Key usage flags (e.g., "digitalSignature", "keyEncipherment").
    pub key_usage: Vec<String>,
    /// Extended key usage OIDs (e.g., "1.3.6.1.5.5.7.3.1" for TLS server).
    pub extended_key_usage: Vec<String>,
    /// Required subject DN components (e.g., "CN", "O", "OU").
    pub subject_dn_components: Vec<String>,
}

/// Response from profile listing.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ProfileListResponse {
    #[serde(default, alias = "entries")]
    entries: Vec<ProfileInfo>,
}

impl DogtagClient {
    /// List all enrollment profiles.
    ///
    /// Sends `GET /ca/v2/profiles` (v1: `/ca/rest/profiles`) and returns summary information
    /// for each profile. Only enabled and visible profiles are typically
    /// relevant for EST enrollment.
    pub async fn list_profiles(&self) -> DogtagResult<Vec<ProfileInfo>> {
        debug!("Listing enrollment profiles");
        let resp = self.get(&self.ca_path("profiles").await?).await?;
        let list: ProfileListResponse = Self::json_response(resp).await?;
        Ok(list.entries)
    }

    /// Get detailed profile definition by ID.
    ///
    /// Sends `GET /ca/v2/profiles/{id}` (v1: `/ca/rest/...`) and returns the full profile
    /// definition including policy sets, constraints, and defaults.
    pub async fn get_profile(&self, id: &str) -> DogtagResult<ProfileDetail> {
        debug!(profile = id, "Fetching profile detail");
        let path = self.ca_path(&format!("profiles/{id}")).await?;
        let resp = self.get(&path).await?;
        Self::json_response(resp).await
    }

    /// Extract CSR-relevant constraints from a profile.
    ///
    /// Parses the profile's policy sets to extract key type constraints,
    /// key usage extensions, and subject DN requirements. The returned
    /// [`ProfileConstraints`] can be translated into EST CSR attributes
    /// for the `/csrattrs` endpoint.
    pub async fn get_profile_constraints(&self, id: &str) -> DogtagResult<ProfileConstraints> {
        let detail = self.get_profile(id).await?;
        Ok(extract_constraints(&detail))
    }
}

/// Parse profile policy sets to extract enrollment constraints.
fn extract_constraints(profile: &ProfileDetail) -> ProfileConstraints {
    let mut constraints = ProfileConstraints::default();

    for policy_set in &profile.policy_sets {
        for policy in &policy_set.policies {
            // Extract key constraints.
            if let Some(ref constraint) = policy.constraint
                && constraint.class_id.as_deref() == Some("keyConstraintImpl")
            {
                for param in &constraint.params {
                    match param.name.as_str() {
                        "keyType" => {
                            if let Some(ref v) = param.value {
                                constraints.key_types.push(v.clone());
                            }
                        }
                        "keyParameters" => {
                            if let Some(ref v) = param.value {
                                for p in v.split(',') {
                                    constraints.key_parameters.push(p.trim().to_owned());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }

            // Extract defaults (key usage, EKU, subject DN).
            for default in &policy.defaults {
                match default.class_id.as_deref() {
                    Some("keyUsageExtDefaultImpl") => {
                        for param in &default.params {
                            if param.value.as_deref() == Some("true") {
                                constraints.key_usage.push(param.name.clone());
                            }
                        }
                    }
                    Some("extendedKeyUsageExtDefaultImpl") => {
                        for param in &default.params {
                            if let Some(ref v) = param.value {
                                constraints.extended_key_usage.push(v.clone());
                            }
                        }
                    }
                    Some("subjectNameDefaultImpl") | Some("nsSubjectNameDefaultImpl") => {
                        for param in &default.params {
                            if param.name == "name"
                                && let Some(ref v) = param.value
                            {
                                // Extract DN component names (CN, O, OU, etc.).
                                for component in v.split(',') {
                                    if let Some(name) = component.split('=').next() {
                                        let name = name.trim();
                                        if !name.is_empty()
                                            && !constraints
                                                .subject_dn_components
                                                .contains(&name.to_owned())
                                        {
                                            constraints.subject_dn_components.push(name.to_owned());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    constraints
}
