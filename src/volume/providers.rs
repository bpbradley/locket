//! Provider construction for volumes.

use crate::error::LocketError;
use crate::provider::{
    Provider, ProviderArgs, ProviderError, ReferenceParser, SecretReference, SecretsProvider,
};
use async_trait::async_trait;
use secrecy::SecretString;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::time::timeout;

/// How long a volume waits for its provider. A volume is held while it is
/// provisioned or refreshed, so a provider that never answers would hold
/// it for good.
pub(super) const PATIENCE: Duration = Duration::from_secs(30);

#[async_trait]
pub(super) trait ProviderSource: Send + Sync {
    async fn provider(&self, args: &ProviderArgs) -> Result<Arc<dyn SecretsProvider>, LocketError>;
}

#[async_trait]
impl<S: ProviderSource + ?Sized> ProviderSource for Arc<S> {
    async fn provider(&self, args: &ProviderArgs) -> Result<Arc<dyn SecretsProvider>, LocketError> {
        self.as_ref().provider(args).await
    }
}

/// Gives up on what it wraps after `limit`: a source that is slow to build
/// a provider, and a provider that is slow to answer.
pub(super) struct TimeLimited<T> {
    inner: T,
    limit: Duration,
}

impl<T> TimeLimited<T> {
    pub(super) fn new(inner: T, limit: Duration) -> Self {
        Self { inner, limit }
    }
}

#[async_trait]
impl<S: ProviderSource> ProviderSource for TimeLimited<S> {
    async fn provider(&self, args: &ProviderArgs) -> Result<Arc<dyn SecretsProvider>, LocketError> {
        let provider = timeout(self.limit, self.inner.provider(args))
            .await
            .map_err(|_| ProviderError::TimedOut(self.limit))??;
        Ok(Arc::new(TimeLimited::new(provider, self.limit)))
    }
}

impl ReferenceParser for TimeLimited<Arc<dyn SecretsProvider>> {
    fn parse(&self, raw: &str) -> Option<SecretReference> {
        self.inner.parse(raw)
    }
}

#[async_trait]
impl SecretsProvider for TimeLimited<Arc<dyn SecretsProvider>> {
    async fn fetch_map(
        &self,
        references: &[SecretReference],
    ) -> Result<HashMap<SecretReference, SecretString>, ProviderError> {
        timeout(self.limit, self.inner.fetch_map(references))
            .await
            .map_err(|_| ProviderError::TimedOut(self.limit))?
    }
}

/// Builds each distinct provider configuration once and shares the
/// resulting client between every volume that uses it.
#[derive(Default)]
pub(super) struct SharedProviders {
    cache: RwLock<HashMap<ProviderArgs, Arc<dyn SecretsProvider>>>,
}

#[async_trait]
impl ProviderSource for SharedProviders {
    async fn provider(&self, args: &ProviderArgs) -> Result<Arc<dyn SecretsProvider>, LocketError> {
        if let Some(provider) = self.cache.read().await.get(args) {
            return Ok(provider.clone());
        }

        let provider = Provider::try_from(args.clone())?.build().await?;

        // Another task may have built the same provider while this one
        // was connecting. Keep whichever entered the cache first.
        let mut cache = self.cache.write().await;
        Ok(cache.entry(args.clone()).or_insert(provider).clone())
    }
}
