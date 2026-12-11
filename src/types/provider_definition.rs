//! Typed non-secret inputs to runtime authentication provider candidates.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{ProviderConfigurationInput, ProviderCredentialInput};
use crate::ApiError;

/// A TLS endpoint that preserves the spelling used for OIDC issuer comparison.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct AuthenticationEndpoint(String);

impl AuthenticationEndpoint {
    pub fn new(value: impl Into<String>) -> Result<Self, ApiError> {
        let value = value.into();
        super::security_candidates::validate_endpoint(&value, &["https"])?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AuthenticationEndpoint {
    type Error = ApiError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderClientAuthentication {
    ClientSecretBasic,
    ClientSecretPost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OidcSigningAlgorithm {
    #[serde(rename = "RS256")]
    Rs256,
    #[serde(rename = "ES256")]
    Es256,
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipClaimSource {
    IdToken,
    Userinfo,
    Profile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipKeyMode {
    FullPath,
    ImmutableId,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProviderMembership {
    LocalOnly {
        refresh_interval_seconds: u32,
        max_stale_seconds: u32,
    },
    ProviderGroups {
        refresh_interval_seconds: u32,
        max_stale_seconds: u32,
        claim_source: MembershipClaimSource,
        claim_pointer: String,
        key_mode: MembershipKeyMode,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProviderAdmission {
    ExistingOnly,
    ProvisionWithoutGrants,
    SubjectAllowlist { subjects: Vec<String> },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedBearerPolicy {
    pub audience: String,
    pub allowed_client_ids: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcProviderDefinition {
    pub issuer: AuthenticationEndpoint,
    pub client_id: String,
    pub client_authentication: ProviderClientAuthentication,
    pub scopes: Vec<String>,
    pub signing_algorithms: Vec<OidcSigningAlgorithm>,
    pub membership: ProviderMembership,
    pub admission: ProviderAdmission,
    #[serde(
        default,
        deserialize_with = "crate::openapi::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub retain_refresh_tokens: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegated_bearer: Option<DelegatedBearerPolicy>,
}

impl OidcProviderDefinition {
    /// Bind this definition to its write-only credential action.
    pub fn with_credential(
        self,
        credential: ProviderCredentialInput,
    ) -> Result<ProviderConfigurationInput, ApiError> {
        ProviderConfigurationInput::oidc(self, credential)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthProfile {
    Github,
    JsonUser,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthSubjectType {
    String,
    Integer,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthProviderDefinition {
    pub profile: OAuthProfile,
    pub authorization_endpoint: AuthenticationEndpoint,
    pub token_endpoint: AuthenticationEndpoint,
    pub profile_endpoint: AuthenticationEndpoint,
    pub client_id: String,
    pub client_authentication: ProviderClientAuthentication,
    pub scopes: Vec<String>,
    pub subject_pointer: String,
    pub subject_type: OAuthSubjectType,
    pub name_pointer: String,
    pub membership: ProviderMembership,
    pub admission: ProviderAdmission,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profile_headers: BTreeMap<String, String>,
}

impl OAuthProviderDefinition {
    /// Bind this definition to its write-only credential action.
    pub fn with_credential(
        self,
        credential: ProviderCredentialInput,
    ) -> Result<ProviderConfigurationInput, ApiError> {
        ProviderConfigurationInput::oauth(self, credential)
    }
}

impl TryFrom<serde_json::Value> for OidcProviderDefinition {
    type Error = ApiError;

    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        serde_json::from_value(value).map_err(|_| ApiError::InvalidSecurityConfiguration)
    }
}

impl TryFrom<serde_json::Value> for OAuthProviderDefinition {
    type Error = ApiError;

    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        serde_json::from_value(value).map_err(|_| ApiError::InvalidSecurityConfiguration)
    }
}
