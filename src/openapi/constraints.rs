use std::fmt;

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A scalar or collection outside the range declared by its wire schema.
#[derive(Debug, thiserror::Error)]
#[error("Value is outside the range specified by the OpenAPI schema")]
pub struct ConstraintError;

/// Inclusive bounds from an integer schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "i64")]
pub struct BoundedInteger<const MIN: i64, const MAX: i64>(i64);

impl<const MIN: i64, const MAX: i64> TryFrom<i64> for BoundedInteger<MIN, MAX> {
    type Error = ConstraintError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        if (MIN..=MAX).contains(&value) {
            Ok(Self(value))
        } else {
            Err(ConstraintError)
        }
    }
}

impl<const MIN: i64, const MAX: i64> BoundedInteger<MIN, MAX> {
    pub fn get(self) -> i64 {
        self.0
    }
}

impl<const MIN: i64, const MAX: i64> fmt::Display for BoundedInteger<MIN, MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A string subject to JSON Schema character-count limits.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct BoundedString<const MIN: usize, const MAX: usize>(String);

impl<const MIN: usize, const MAX: usize> TryFrom<String> for BoundedString<MIN, MAX> {
    type Error = ConstraintError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        if (MIN..=MAX).contains(&value.chars().count()) {
            Ok(Self(value))
        } else {
            Err(ConstraintError)
        }
    }
}

impl<const MIN: usize, const MAX: usize> BoundedString<MIN, MAX> {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A list whose inclusive size bounds hold when constructed or deserialized.
#[derive(Clone, Serialize)]
pub struct BoundedList<T, const MIN: usize, const MAX: usize>(Vec<T>);

impl<T, const MIN: usize, const MAX: usize> TryFrom<Vec<T>> for BoundedList<T, MIN, MAX> {
    type Error = ConstraintError;
    fn try_from(values: Vec<T>) -> Result<Self, Self::Error> {
        if (MIN..=MAX).contains(&values.len()) {
            Ok(Self(values))
        } else {
            Err(ConstraintError)
        }
    }
}

impl<T, const MIN: usize, const MAX: usize> BoundedList<T, MIN, MAX> {
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }
}

impl<'de, T: Deserialize<'de>, const MIN: usize, const MAX: usize> Deserialize<'de>
    for BoundedList<T, MIN, MAX>
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<T>::deserialize(deserializer)?
            .try_into()
            .map_err(serde::de::Error::custom)
    }
}

/// Secret wire fields redact diagnostics and serialize only on explicit encoding.
#[derive(Clone)]
pub struct WireSecret<const MIN: usize = 0, const MAX: usize = { usize::MAX }>(SecretString);

impl<const MIN: usize, const MAX: usize> WireSecret<MIN, MAX> {
    pub fn new(value: SecretString) -> Result<Self, ConstraintError> {
        if (MIN..=MAX).contains(&value.expose_secret().chars().count()) {
            Ok(Self(value))
        } else {
            Err(ConstraintError)
        }
    }
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }
}

impl<const MIN: usize, const MAX: usize> fmt::Debug for WireSecret<MIN, MAX> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WireSecret(<redacted>)")
    }
}

impl<const MIN: usize, const MAX: usize> Serialize for WireSecret<MIN, MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose_secret())
    }
}

impl<'de, const MIN: usize, const MAX: usize> Deserialize<'de> for WireSecret<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(SecretString::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

macro_rules! protocol_secret {
    ($name:ident, $prefix:literal) => {
        #[derive(Clone, Debug, Serialize, Deserialize)]
        #[serde(try_from = "WireSecret")]
        pub struct $name(WireSecret);
        impl TryFrom<WireSecret> for $name {
            type Error = ConstraintError;
            fn try_from(secret: WireSecret) -> Result<Self, Self::Error> {
                let valid = secret
                    .expose_secret()
                    .strip_prefix($prefix)
                    .is_some_and(|hex| {
                        hex.len() == 64
                            && hex
                                .bytes()
                                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                    });
                if valid {
                    Ok(Self(secret))
                } else {
                    Err(ConstraintError)
                }
            }
        }
        impl $name {
            pub fn expose_secret(&self) -> &str {
                self.0.expose_secret()
            }
        }
    };
}

protocol_secret!(CredentialApprovalSecret, "hca1.");
protocol_secret!(InteractionSecret, "hai1.");

/// An ordered array with no duplicate elements.
#[derive(Clone, Serialize)]
pub struct UniqueList<T>(Vec<T>);

impl<T: Ord> TryFrom<Vec<T>> for UniqueList<T> {
    type Error = ConstraintError;
    fn try_from(values: Vec<T>) -> Result<Self, Self::Error> {
        let distinct: std::collections::BTreeSet<_> = values.iter().collect();
        if distinct.len() == values.len() {
            Ok(Self(values))
        } else {
            Err(ConstraintError)
        }
    }
}

impl<T> UniqueList<T> {
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }
}

impl<'de, T: Ord + Deserialize<'de>> Deserialize<'de> for UniqueList<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<T>::deserialize(deserializer)?
            .try_into()
            .map_err(serde::de::Error::custom)
    }
}
