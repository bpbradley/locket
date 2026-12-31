//! Defines secret reference types and parsing logic for each supported provider.
use std::str::FromStr;
use thiserror::Error;

#[cfg(feature = "bao")]
mod bao;
#[cfg(feature = "bws")]
mod bws;
#[cfg(feature = "infisical")]
mod infisical;
#[cfg(any(feature = "op", feature = "connect"))]
mod op;
#[cfg(any(
    feature = "op",
    feature = "connect",
    feature = "bao",
    feature = "infisical"
))]
mod url_syntax;
#[cfg(feature = "bao")]
pub use bao::{BaoMount, BaoParseError, BaoReference, BaoSecretLocation};
#[cfg(feature = "bws")]
pub use bws::BwsReference;
#[cfg(feature = "infisical")]
pub use infisical::{
    InfisicalParseError, InfisicalPath, InfisicalProjectId, InfisicalReference,
    InfisicalSecretType, InfisicalSlug,
};
#[cfg(any(feature = "op", feature = "connect"))]
pub use op::{OpParseError, OpReference};
#[cfg(any(
    feature = "op",
    feature = "connect",
    feature = "bao",
    feature = "infisical"
))]
pub use url_syntax::{ReferenceUrl, UrlReference, UrlReferenceError};

/// Errors that can occur when parsing a specific Secret Reference string.
#[derive(Debug, Error)]
pub enum ReferenceParseError {
    #[error("unknown or invalid secret format")]
    UnknownFormat,

    #[cfg(any(feature = "op", feature = "connect"))]
    #[error(transparent)]
    Op(#[from] UrlReferenceError<OpParseError>),

    #[cfg(feature = "bws")]
    #[error("invalid BWS UUID: {0}")]
    Bws(#[from] uuid::Error),

    #[cfg(feature = "infisical")]
    #[error(transparent)]
    Infisical(#[from] UrlReferenceError<InfisicalParseError>),

    #[cfg(feature = "bao")]
    #[error(transparent)]
    Bao(#[from] UrlReferenceError<BaoParseError>),
}

/// A parsed reference to a secret.
///
/// This enum represents a valid pointer to a secret. It guarantees that the
/// syntax matches the requirements of the specific provider.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SecretReference {
    #[cfg(any(feature = "op", feature = "connect"))]
    /// A 1Password reference
    OnePassword(OpReference),

    #[cfg(feature = "bws")]
    /// A Bitwarden Secrets Manager reference (UUID)
    Bws(BwsReference),

    #[cfg(feature = "infisical")]
    /// An Infisical reference
    Infisical(InfisicalReference),

    #[cfg(feature = "bao")]
    /// An OpenBao / Vault reference
    Bao(BaoReference),

    #[cfg(any(test, doctest, feature = "testing"))]
    /// A mock reference for testing purposes
    Mock(String),
}

/// Defines the strict syntax rules for a specific reference type.
///
/// This trait is a static factory that attempts to construct a concrete type (Self)
/// from a raw string. It should contain the regex, prefix checking, or validation
/// logic specific to a single provider
pub trait ReferenceSyntax: Sized {
    fn try_parse(raw: &str) -> Option<Self>;
}

/// A runtime interface for providers or configurations that can detect secret references.
///
/// Unlike `ReferenceSyntax`, which is specific to a concrete type, this trait
/// returns the unified `SecretReference`.
pub trait ReferenceParser: Send + Sync {
    fn parse(&self, raw: &str) -> Option<SecretReference>;
}

/// Downcasting trait which defines how to safely extract a concrete reference type from the generic `SecretReference` enum.
pub trait Extract: Sized {
    fn extract(r: &SecretReference) -> Option<&Self>;
}

/// Links a provider to its specific reference implementation.
pub trait HasReference {
    type Reference: ReferenceSyntax + Into<SecretReference> + Extract;
}

/// Blanket implementation for `ReferenceParser` that implements the `HasReference` trait.
impl<T> ReferenceParser for T
where
    T: HasReference + Send + Sync,
{
    fn parse(&self, raw: &str) -> Option<SecretReference> {
        let parsed = T::Reference::try_parse(raw)?;
        Some(parsed.into())
    }
}

impl std::fmt::Display for SecretReference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(any(feature = "op", feature = "connect"))]
            Self::OnePassword(reference) => write!(f, "{}", reference),

            #[cfg(feature = "bws")]
            Self::Bws(reference) => write!(f, "{}", reference),

            #[cfg(feature = "infisical")]
            Self::Infisical(reference) => write!(f, "{}", reference),

            #[cfg(feature = "bao")]
            Self::Bao(reference) => write!(f, "{}", reference),

            #[cfg(any(test, doctest, feature = "testing"))]
            Self::Mock(reference) => write!(f, "{}", reference),
        }
    }
}

impl FromStr for SecretReference {
    type Err = ReferenceParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        #[cfg(any(feature = "op", feature = "connect"))]
        if let Some(reference) = url_syntax::attempt(s) {
            return Ok(Self::OnePassword(reference?));
        }

        #[cfg(feature = "infisical")]
        if let Some(reference) = url_syntax::attempt(s) {
            return Ok(Self::Infisical(reference?));
        }

        // Check BWS
        #[cfg(feature = "bws")]
        if let Ok(bws_ref) = BwsReference::from_str(s) {
            return Ok(Self::Bws(bws_ref));
        }

        #[cfg(feature = "bao")]
        if let Some(reference) = url_syntax::attempt(s) {
            return Ok(Self::Bao(reference?));
        }

        // Fallback
        Err(ReferenceParseError::UnknownFormat)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_invalid() {
        assert!(SecretReference::from_str("not-a-secret").is_err());
    }

    #[cfg(feature = "bao")]
    #[test]
    fn text_of_more_than_one_line_is_never_a_reference() {
        struct Parser;
        impl HasReference for Parser {
            type Reference = BaoReference;
        }

        let reference = Parser.parse("bao://secret/app/field");
        assert!(reference.is_some());
        // URL parsing drops these from the end, so they are no part of it.
        assert_eq!(Parser.parse("bao://secret/app/field \u{1}\n"), reference);

        for text in [
            "bao://secret/app/field\nPASSWORD=inline-marker",
            "bao://secret/app/field\tPASSWORD=inline-marker",
        ] {
            assert!(Parser.parse(text).is_none(), "{text:?}");
            assert!(SecretReference::from_str(text).is_err(), "{text:?}");
        }
    }
}
