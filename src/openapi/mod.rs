//! Generated request and response types for the pinned Hubuum release.
//!
//! Pass a type from [`operations`] to the async or blocking client's
//! `openapi` method. The client state selects the supported authentication
//! schemes. Responses preserve headers and status alongside their typed body.
//!
//! ```no_run
//! # #[cfg(feature = "async")]
//! # async fn read() -> Result<(), hubuum_client::ApiError> {
//! use hubuum_client::{Client, openapi::operations::GetApiV1AuthMethods};
//! let client = Client::from_url("https://hubuum.example")?;
//! let methods = client.openapi(GetApiV1AuthMethods {}).await?.body;
//! println!("{} authentication methods", methods.methods.len());
//! # Ok(()) }
//! ```
//!
//! Generated calls make a single HTTP attempt. Use the high-level authentication
//! and session workflows for origin binding, approvals, and token rotation.
//! Use the streaming APIs to consume incremental search events or export data.
mod constraints;
pub use constraints::{
    BoundedInteger, BoundedList, BoundedString, ConstraintError, CredentialApprovalSecret,
    InteractionSecret, UniqueList, WireSecret,
};
pub mod models;
pub mod operations;
mod transport;
pub use transport::{
    BearerOperation, OpenApiResponse, OpenApiResult, Operation, PublicOperation, RedirectLocation,
    RequestParts,
};
mod sealed {
    pub trait Sealed {}
}

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A nullable, optional property. Omission and explicit null have different
/// meanings in partial updates. Generated structs omit the Missing variant.
#[derive(Default, Clone, PartialEq, Eq)]
pub enum Presence<T> {
    #[default]
    Missing,
    Null,
    Value(T),
}

impl<T> Presence<T> {
    pub fn is_missing(&self) -> bool {
        matches!(self, Self::Missing)
    }
}

impl<T: Serialize> Serialize for Presence<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Value(value) => value.serialize(serializer),
            Self::Null => serializer.serialize_none(),
            Self::Missing => Err(serde::ser::Error::custom(
                "an omitted property has no JSON value",
            )),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Presence<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Option::<T>::deserialize(deserializer)?.map_or(Self::Null, Self::Value))
    }
}

pub(crate) fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}
