//! A provider whose callers can be told to stop waiting.

use super::{ProviderError, ReferenceParser, SecretReference, SecretsProvider};
use async_trait::async_trait;
use secrecy::SecretString;
use std::collections::HashMap;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// Gives up on a request once `stop` is cancelled.
///
/// Most of a refresh is waiting for the provider. Whoever wants a refresh
/// to end uses this and lets it finish: dropping it could leave a write
/// running on a thread of its own.
pub(crate) struct Interruptible {
    provider: Arc<dyn SecretsProvider>,
    stop: CancellationToken,
}

impl Interruptible {
    pub(crate) fn new(provider: Arc<dyn SecretsProvider>, stop: CancellationToken) -> Self {
        Self { provider, stop }
    }
}

impl ReferenceParser for Interruptible {
    fn parse(&self, raw: &str) -> Option<SecretReference> {
        self.provider.parse(raw)
    }
}

#[async_trait]
impl SecretsProvider for Interruptible {
    async fn fetch_map(
        &self,
        references: &[SecretReference],
    ) -> Result<HashMap<SecretReference, SecretString>, ProviderError> {
        tokio::select! {
            biased;
            () = self.stop.cancelled() => Err(ProviderError::Interrupted),
            answer = self.provider.fetch_map(references) => answer,
        }
    }
}
