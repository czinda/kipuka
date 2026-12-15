//! What a token can actually do, asked of the token.
//!
//! Before this module, every mechanism gate in the crate consulted a
//! **static table** compiled into the provider module — `entrust.rs`,
//! `utimaco.rs`, `kryoptic.rs`, `thales_csp.rs`, `thales_tct.rs` — each
//! a hand-written `Vec<MechanismType>` asserting what that vendor's
//! middleware supports.  Those tables decided whether key generation was
//! attempted at all.
//!
//! That is the wrong source of truth twice over. A table cannot know
//! which firmware a particular token runs, which algorithms its licence
//! unlocks, or what its FIPS mode has disabled; and when the table is
//! wrong it is wrong in the dangerous direction. Not one of the five
//! listed any `CKM_ML_*` mechanism, so `[hsm].serverkeygen` with an
//! ML-DSA algorithm returned "not supported by HSM" on a token that
//! supports it perfectly well. That is issue #13's "no provider
//! advertises the mechanisms": not a gap in the tokens, a gap in a
//! hard-coded list.
//!
//! `TokenCapabilities` asks the token instead, with
//! `C_GetMechanismList`, and the gates read the answer.
//!
//! # Fail closed
//!
//! [`TokenCapabilities::probe`] returns an error if the token will not
//! answer. The caller must treat that as fatal rather than falling back
//! to a static table: a token that cannot be asked what it supports is a
//! token whose answers cannot be trusted, and guessing on its behalf is
//! how the static tables became a problem.
//!
//! # Two known limits of the probe
//!
//! `cryptoki` 0.12.1's `get_mechanism_list`
//! (`context/slot_token_management.rs:154-157`) ends with
//! `filter_map(|type_| type_.try_into().ok())`, which **silently drops**
//! every mechanism value the crate does not have a `MechanismType`
//! constant for — all vendor-defined mechanisms among them. So a
//! mechanism missing from [`TokenCapabilities`] may be one the token
//! does not have, or one this version of `cryptoki` cannot name. The
//! count is not recoverable — the filter runs before the function
//! returns and `cryptoki` exposes no raw list — so a gate that refuses
//! an operation says what the token reported rather than claiming the
//! token lacks the mechanism. kipuka uses no vendor-defined mechanism,
//! so none of its own gates is affected.
//!
//! `MechanismType` derives neither `Hash` nor `Ord`
//! (`mechanism/mod.rs:33`), so the list is a `Vec` searched linearly,
//! not a set. The lists run to a few dozen entries and are consulted
//! once per key generation, so this costs nothing worth fixing.

use cryptoki::mechanism::MechanismType;
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ValidationType};
use cryptoki::slot::Slot;

use crate::error::{HsmError, HsmResult};
use crate::pkcs11::Pkcs11Context;
use crate::providers::HsmProvider;

/// The mechanisms a token reports, and its validation objects if any.
#[derive(Debug, Clone)]
pub struct TokenCapabilities {
    mechanisms: Vec<MechanismType>,
    validations: Vec<FipsValidation>,
}

/// One `CKO_VALIDATION` object a token exposes.
///
/// PKCS#11 3.2 lets a token describe its own validation — the standard
/// it was validated against, the level, and how the module is named in
/// that validation's documentation. A token that exposes one is making a
/// claim about itself; it is not proof, and kipuka records it as a claim.
#[derive(Debug, Clone)]
pub struct FipsValidation {
    /// Software, hardware, firmware or hybrid, as the token reports it.
    pub validation_type: Option<ValidationType>,
    /// Level, whose meaning is specific to the validation type. For a
    /// NIST CMVP FIPS 140-3 validation this is the security level.
    pub level: Option<u64>,
    /// How the module is identified in the validation documentation.
    pub module_id: Option<String>,
}

impl TokenCapabilities {
    /// Ask the token what it supports.
    ///
    /// # Errors
    ///
    /// Returns [`HsmError::SlotAccess`] if `C_GetMechanismList` fails.
    /// Treat it as fatal: see the module docs on failing closed.
    pub fn probe(context: &Pkcs11Context, slot: Slot) -> HsmResult<Self> {
        let mechanisms = context.with_pkcs11(|pkcs11| {
            pkcs11.get_mechanism_list(slot).map_err(|e| {
                HsmError::SlotAccess(format!(
                    "C_GetMechanismList failed for slot {slot}: {e}. kipuka will not \
                     guess what this token supports"
                ))
            })
        })?;

        let validations = Self::probe_validations(context, slot);

        tracing::info!(
            slot = %slot,
            mechanisms = mechanisms.len(),
            validations = validations.len(),
            "probed token capabilities"
        );

        Ok(Self {
            mechanisms,
            validations,
        })
    }

    /// Read the token's `CKO_VALIDATION` objects.
    ///
    /// Not an error when it fails: these objects are PKCS#11 3.2 and
    /// most tokens in service expose none. An empty result means "the
    /// token claimed nothing", which is what [`FipsPosture::Attested`]
    /// then refuses.
    fn probe_validations(context: &Pkcs11Context, slot: Slot) -> Vec<FipsValidation> {
        let session = match context.with_pkcs11(|pkcs11| {
            pkcs11
                .open_ro_session(slot)
                .map_err(|e| HsmError::SessionCreate(e.to_string()))
        }) {
            Ok(session) => session,
            Err(e) => {
                tracing::debug!(error = %e, "no session for validation probe");
                return Vec::new();
            }
        };

        let handles = match session.find_objects(&[Attribute::Class(ObjectClass::VALIDATION)]) {
            Ok(handles) => handles,
            Err(e) => {
                // Expected on a PKCS#11 2.40 token: it does not know the
                // object class.
                tracing::debug!(error = %e, "token reports no validation objects");
                return Vec::new();
            }
        };

        handles
            .into_iter()
            .filter_map(|handle| {
                let attributes = session
                    .get_attributes(
                        handle,
                        &[
                            AttributeType::ValidationType,
                            AttributeType::ValidationLevel,
                            AttributeType::ValidationModuleId,
                        ],
                    )
                    .ok()?;

                let mut validation = FipsValidation {
                    validation_type: None,
                    level: None,
                    module_id: None,
                };
                for attribute in attributes {
                    match attribute {
                        Attribute::ValidationType(kind) => validation.validation_type = Some(kind),
                        Attribute::ValidationLevel(level) => validation.level = Some(level.into()),
                        Attribute::ValidationModuleId(id) => {
                            validation.module_id =
                                String::from_utf8(id).ok().map(|id| id.trim().to_string())
                        }
                        _ => {}
                    }
                }
                Some(validation)
            })
            .collect()
    }

    /// Build capabilities from a known mechanism list, for tests and for
    /// callers that have already probed.
    pub fn from_mechanisms(mechanisms: Vec<MechanismType>) -> Self {
        Self {
            mechanisms,
            validations: Vec::new(),
        }
    }

    /// Whether the token reported `mechanism`.
    pub fn supports(&self, mechanism: MechanismType) -> bool {
        self.mechanisms.contains(&mechanism)
    }

    /// Require `mechanism`, naming it in the error.
    ///
    /// `what` is the PKCS#11 name as an operator would grep for it, e.g.
    /// `"CKM_ML_DSA_KEY_PAIR_GEN"`.
    pub fn require(&self, mechanism: MechanismType, what: &str) -> HsmResult<()> {
        if self.supports(mechanism) {
            return Ok(());
        }
        // Phrased as what the token reported, not as what the token
        // lacks: `cryptoki` drops mechanism values it cannot name, so
        // absence from this list is not quite proof of absence from the
        // token.  See the module docs.
        Err(HsmError::UnsupportedMechanism(format!(
            "{what} is not among the {} mechanisms this token reports",
            self.mechanisms.len()
        )))
    }

    /// Every mechanism the token reported.
    pub fn mechanisms(&self) -> &[MechanismType] {
        &self.mechanisms
    }

    /// The validation objects the token exposes, if any.
    pub fn validations(&self) -> &[FipsValidation] {
        &self.validations
    }

    /// Log how the probe differs from the provider's static table.
    ///
    /// The tables are documentation now, not a gate, and documentation
    /// that nothing checks goes stale. This runs once at startup and
    /// says which way each difference falls, so a table that is wrong
    /// gets noticed instead of quietly misdescribing a vendor.
    pub fn log_drift_from(&self, provider: HsmProvider) {
        let documented = provider.config().supported_mechanisms;

        let undocumented: Vec<String> = self
            .mechanisms
            .iter()
            .filter(|m| !documented.contains(m))
            .map(|m| format!("{m:?}"))
            .collect();
        let absent: Vec<String> = documented
            .iter()
            .filter(|m| !self.mechanisms.contains(m))
            .map(|m| format!("{m:?}"))
            .collect();

        if !absent.is_empty() {
            tracing::warn!(
                provider = ?provider,
                mechanisms = %absent.join(", "),
                "token does not report mechanisms the provider table documents; the \
                 table is advisory and the token's answer is what kipuka uses"
            );
        }
        if !undocumented.is_empty() {
            tracing::info!(
                provider = ?provider,
                count = undocumented.len(),
                mechanisms = %undocumented.join(", "),
                "token reports mechanisms the provider table does not document"
            );
        }
    }
}

/// What kipuka requires of a token's own FIPS claim.
///
/// # What no setting here can do
///
/// **In no configuration does kipuka become FIPS 140-3 validated.**
/// kipuka is not a cryptographic module. Its own cryptography sits
/// outside any token's boundary: TLS through `ring` (via rustls),
/// OpenSSL through `native-ossl`, the RFC 5649 key unwrap in
/// `crate::kwp`, and serial-number generation. A validated token
/// protects the CA private key and performs the signature; it does not
/// place kipuka inside its validation.
///
/// What these settings do is check, and record, whether the *token*
/// claims a validation — which is a prerequisite for a deployment's own
/// FIPS story, not a substitute for one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FipsPosture {
    /// Ask nothing. The default, and what every build did before this
    /// existed.
    #[default]
    Off,
    /// Require the token to expose at least one `CKO_VALIDATION` object
    /// at startup, and refuse to start otherwise. The token's claim is
    /// taken at face value and recorded; nothing verifies it against the
    /// CMVP registry.
    Attested,
    /// Reserved: check the validation flag on each operation, so an
    /// operation that leaves the validated boundary is refused rather
    /// than reported after the fact.
    ///
    /// **Not implemented.** Accepted by config so the vocabulary can be
    /// widened without breaking deployments, and refused at startup with
    /// a message saying so — rather than silently behaving as
    /// [`Attested`](Self::Attested), which is the failure mode this
    /// three-state shape exists to avoid.
    PerOperation,
}

impl TokenCapabilities {
    /// Apply a FIPS posture to what the token claimed.
    ///
    /// # Errors
    ///
    /// Returns [`HsmError::UnsupportedMechanism`] when the posture is
    /// not satisfied. Call at startup, not per request.
    pub fn check_fips_posture(&self, posture: FipsPosture) -> HsmResult<()> {
        match posture {
            FipsPosture::Off => Ok(()),
            FipsPosture::PerOperation => Err(HsmError::UnsupportedMechanism(
                "[hsm].require_fips = \"per-operation\" is not implemented: kipuka \
                 cannot yet check a validation flag per operation. Use \"attested\" \
                 to require the token's startup claim, or \"off\"."
                    .into(),
            )),
            FipsPosture::Attested => {
                if self.validations.is_empty() {
                    return Err(HsmError::UnsupportedMechanism(
                        "[hsm].require_fips = \"attested\" requires the token to expose a \
                         CKO_VALIDATION object, and this one exposes none. PKCS#11 2.40 \
                         tokens cannot expose one at all; a validated token in a \
                         non-validated mode may also expose none."
                            .into(),
                    ));
                }
                for validation in &self.validations {
                    tracing::info!(
                        validation_type = ?validation.validation_type,
                        level = ?validation.level,
                        module_id = ?validation.module_id,
                        "token claims a validation; kipuka records the claim and does \
                         not verify it, and kipuka itself is not within its boundary"
                    );
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(mechanisms: &[MechanismType]) -> TokenCapabilities {
        TokenCapabilities::from_mechanisms(mechanisms.to_vec())
    }

    #[test]
    fn a_reported_mechanism_is_supported() {
        let caps = caps(&[
            MechanismType::RSA_PKCS_KEY_PAIR_GEN,
            MechanismType::AES_KEY_GEN,
        ]);
        assert!(caps.supports(MechanismType::AES_KEY_GEN));
        assert!(
            caps.require(MechanismType::AES_KEY_GEN, "CKM_AES_KEY_GEN")
                .is_ok()
        );
    }

    #[test]
    fn an_unreported_mechanism_is_refused_by_name() {
        let caps = caps(&[MechanismType::RSA_PKCS_KEY_PAIR_GEN]);
        assert!(!caps.supports(MechanismType::ML_DSA_KEY_PAIR_GEN));

        let error = caps
            .require(
                MechanismType::ML_DSA_KEY_PAIR_GEN,
                "CKM_ML_DSA_KEY_PAIR_GEN",
            )
            .expect_err("not reported");
        assert!(
            error.to_string().contains("CKM_ML_DSA_KEY_PAIR_GEN"),
            "an operator greps for the PKCS#11 name: {error}"
        );
    }

    #[test]
    fn a_token_reporting_ml_dsa_can_generate_ml_dsa() {
        // The whole point of probing: no provider's static table lists
        // CKM_ML_DSA_KEY_PAIR_GEN, so before this a token offering it
        // was refused anyway (#13).
        let caps = caps(&[MechanismType::ML_DSA_KEY_PAIR_GEN]);
        assert!(caps.supports(MechanismType::ML_DSA_KEY_PAIR_GEN));

        for provider in [
            HsmProvider::Entrust,
            HsmProvider::Utimaco,
            HsmProvider::Kryoptic,
            HsmProvider::ThalesCsp,
            HsmProvider::ThalesTct,
        ] {
            assert!(
                !provider
                    .config()
                    .supported_mechanisms
                    .contains(&MechanismType::ML_DSA_KEY_PAIR_GEN),
                "{provider:?}'s table lists ML-DSA now; the comment above is stale and \
                 this test should be rewritten rather than deleted"
            );
        }
    }

    #[test]
    fn off_accepts_a_token_that_claims_nothing() {
        assert!(caps(&[]).check_fips_posture(FipsPosture::Off).is_ok());
    }

    #[test]
    fn attested_refuses_a_token_that_claims_nothing() {
        let error = caps(&[])
            .check_fips_posture(FipsPosture::Attested)
            .expect_err("no validation object");
        assert!(error.to_string().contains("CKO_VALIDATION"), "{error}");
    }

    #[test]
    fn attested_accepts_a_token_that_claims_a_validation() {
        let mut caps = caps(&[]);
        caps.validations.push(FipsValidation {
            validation_type: Some(ValidationType::HARDWARE),
            level: Some(3),
            module_id: Some("Example HSM".into()),
        });
        assert!(caps.check_fips_posture(FipsPosture::Attested).is_ok());
    }

    #[test]
    fn per_operation_is_refused_rather_than_treated_as_attested() {
        // Silently behaving as `attested` would tell an operator their
        // per-operation check is running when it is not.
        let mut caps = caps(&[]);
        caps.validations.push(FipsValidation {
            validation_type: Some(ValidationType::HARDWARE),
            level: Some(3),
            module_id: None,
        });

        let error = caps
            .check_fips_posture(FipsPosture::PerOperation)
            .expect_err("not implemented");
        assert!(error.to_string().contains("not implemented"), "{error}");
    }

    #[test]
    fn off_is_the_default_posture() {
        assert_eq!(FipsPosture::default(), FipsPosture::Off);
    }
}
