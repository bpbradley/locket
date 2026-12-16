//! Provider construction for volumes.

use crate::error::LocketError;
use crate::provider::{Provider, ProviderArgs, SecretsProvider};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

#[async_trait]
pub(super) trait ProviderSource: Send + Sync {
    async fn provider(&self, args: &ProviderArgs) -> Result<Arc<dyn SecretsProvider>, LocketError>;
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
