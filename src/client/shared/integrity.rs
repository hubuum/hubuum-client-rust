use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{StatusCode, header::HeaderMap};
use sha2::{Digest, Sha256};
use std::io::{Error, ErrorKind, Result};

/// Hash incrementally at the consumer boundary, including manual reads.
#[derive(Default)]
pub(crate) struct Integrity {
    length: Option<u64>,
    expected: Option<[u8; 32]>,
    read: u64,
    hash: Sha256,
    done: bool,
    failed: bool,
}

fn invalid() -> Error {
    Error::new(
        ErrorKind::InvalidData,
        "Incomplete or corrupt artifact download",
    )
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(invalid());
    }
    first
        .map(|value| value.to_str().map_err(|_| invalid()))
        .transpose()
}

fn sha256(raw: &str) -> Result<[u8; 32]> {
    STANDARD
        .decode(raw)
        .map_err(|_| invalid())?
        .try_into()
        .map_err(|_| invalid())
}

impl Integrity {
    pub(crate) fn new(
        status: StatusCode,
        headers: &HeaderMap,
        require_digest: bool,
    ) -> Result<Self> {
        if status != StatusCode::OK
            || headers.contains_key("content-range")
            || single(headers, "content-encoding")?
                .is_some_and(|v| !v.eq_ignore_ascii_case("identity"))
        {
            return Err(invalid());
        }
        let length = single(headers, "content-length")?
            .map(|s| {
                if !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(invalid());
                }
                s.parse().map_err(|_| invalid())
            })
            .transpose()?;
        let digest = single(headers, "content-digest")?
            .map(|s| {
                sha256(
                    s.strip_prefix("sha-256=:")
                        .and_then(|v| v.strip_suffix(':'))
                        .ok_or_else(invalid)?,
                )
            })
            .transpose()?;
        let legacy = single(headers, "digest")?
            .map(|s| sha256(s.strip_prefix("sha-256=").ok_or_else(invalid)?))
            .transpose()?;
        if digest.zip(legacy).is_some_and(|(a, b)| a != b) {
            return Err(invalid());
        }
        let expected = digest.or(legacy);
        let hex = single(headers, "x-hubuum-backup-sha256")?
            .map(|s| {
                if s.len() != 64 || !s.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(invalid());
                }
                let mut bytes = [0; 32];
                for (i, b) in bytes.iter_mut().enumerate() {
                    *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| invalid())?;
                }
                Ok(bytes)
            })
            .transpose()?;
        if expected.zip(hex).is_some_and(|(a, b)| a != b) {
            return Err(invalid());
        }
        let expected = expected.or(hex);
        if require_digest && expected.is_none() {
            return Err(invalid());
        }
        Ok(Self {
            length,
            expected,
            ..Self::default()
        })
    }

    pub(crate) fn expected(&self) -> Option<&[u8; 32]> {
        self.expected.as_ref()
    }
    pub(crate) fn done(&self) -> bool {
        self.done
    }
    pub(crate) fn require_fresh(&self) -> Result<()> {
        if self.done || self.read != 0 {
            return Err(invalid());
        }
        Ok(())
    }
    pub(crate) fn fail(&mut self) {
        self.failed = true;
        self.done = true;
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) -> Result<()> {
        self.read = self
            .read
            .checked_add(bytes.len() as u64)
            .ok_or_else(invalid)?;
        if self.length.is_some_and(|n| self.read > n) {
            self.fail();
            return Err(invalid());
        }
        if self.expected.is_some() {
            self.hash.update(bytes);
        }
        Ok(())
    }

    pub(crate) fn finish(&mut self) -> Result<()> {
        if !self.done {
            self.done = true;
            self.failed = self.length.is_some_and(|n| n != self.read)
                || self
                    .expected
                    .is_some_and(|sha| sha != <[u8; 32]>::from(self.hash.finalize_reset()));
        }
        if self.failed {
            return Err(invalid());
        }
        Ok(())
    }
}
