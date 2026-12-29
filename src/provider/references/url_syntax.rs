//! References written as a URL under a scheme of their own, such as
//! `op://vault/item/field`.

use super::ReferenceSyntax;
use std::ops::Deref;
use thiserror::Error;
use url::Url;

/// The text of a reference, parsed as a URL.
///
/// URL parsing drops tabs and line breaks silently. With them gone,
/// the lines of a whole file would read as one reference, so text that
/// holds any is never a `ReferenceUrl`.
#[derive(Debug)]
pub struct ReferenceUrl<'a> {
    written: &'a str,
    url: Url,
}

impl<'a> ReferenceUrl<'a> {
    fn parse(written: &'a str) -> Result<Self, UrlError> {
        if written.contains(['\t', '\n', '\r']) {
            return Err(UrlError::Whitespace);
        }
        Ok(Self {
            written,
            url: Url::parse(written)?,
        })
    }

    /// The text as it was written. The parsed URL is normalized.
    pub fn as_written(&self) -> &'a str {
        self.written
    }
}

impl Deref for ReferenceUrl<'_> {
    type Target = Url;

    fn deref(&self) -> &Url {
        &self.url
    }
}

/// Why the text of a reference is not a URL.
#[derive(Debug, Error)]
pub enum UrlError {
    #[error("a reference holds no tab and no line break")]
    Whitespace,

    #[error(transparent)]
    Parse(#[from] url::ParseError),
}

/// A reference type that is written as a URL.
///
/// An implementation is handed the parsed URL and never the text, so the
/// scheme check, the characters a reference cannot hold and the warning
/// about text that only opens like a reference are the same for all.
pub trait UrlReference: Sized {
    /// The scheme that opens the reference, without `://`.
    const SCHEME: &'static str;

    /// Why the parts of a URL do not make a reference. Its messages never
    /// quote the URL: whatever opens with the scheme is tried as a
    /// reference, and it can be a whole file.
    type Err: std::error::Error + 'static;

    fn from_url(url: &ReferenceUrl<'_>) -> Result<Self, Self::Err>;
}

/// Why text is not a reference of a type that is written as a URL.
#[derive(Debug, Error)]
pub enum UrlReferenceError<E: std::error::Error + 'static> {
    #[error("reference must start with '{0}://'")]
    Scheme(&'static str),

    #[error("invalid URL structure: {0}")]
    Url(#[from] UrlError),

    #[error(transparent)]
    Parts(E),
}

pub(super) fn parse<T: UrlReference>(raw: &str) -> Result<T, UrlReferenceError<T::Err>> {
    let opens = raw
        .strip_prefix(T::SCHEME)
        .is_some_and(|rest| rest.starts_with("://"));
    if !opens {
        return Err(UrlReferenceError::Scheme(T::SCHEME));
    }

    let url = ReferenceUrl::parse(raw)?;
    T::from_url(&url).map_err(UrlReferenceError::Parts)
}

/// `None` for text that does not open with the scheme of `T`, which is no
/// attempt at such a reference.
pub(super) fn attempt<T: UrlReference>(raw: &str) -> Option<Result<T, UrlReferenceError<T::Err>>> {
    match parse(raw) {
        Err(UrlReferenceError::Scheme(_)) => None,
        attempted => Some(attempted),
    }
}

impl<T: UrlReference> ReferenceSyntax for T {
    fn try_parse(raw: &str) -> Option<Self> {
        attempt(raw)?
            .inspect_err(|e| {
                tracing::warn!(
                    "text that opens with '{}://' is not a reference: {e}",
                    T::SCHEME
                );
            })
            .ok()
    }
}
