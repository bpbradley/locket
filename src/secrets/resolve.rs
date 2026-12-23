//! Turns template text into its final form. The resolver knows nothing of
//! routes, destinations or the disk, and does not decide what to publish
//! when resolution fails.

use crate::provider::{ProviderError, SecretsProvider};
use crate::secrets::route::Input;
use crate::template::Template;
use secrecy::{ExposeSecret, SecretString};
use std::sync::Arc;
use tracing::{debug, info, warn};

pub(super) enum Text {
    /// Configuration text, which lives as long as the configuration.
    Inline(Arc<str>),
    /// Text read or rendered for this publication, wiped when dropped.
    Secret(SecretString),
}

impl Text {
    pub(super) fn expose(&self) -> &str {
        match self {
            Self::Inline(text) => text,
            Self::Secret(text) => text.expose_secret(),
        }
    }
}

pub(super) struct Snapshot {
    pub(super) input: Input,
    pub(super) text: Text,
}

pub(super) enum Resolution {
    Rendered(SecretString),
    /// Nothing to resolve. The snapshot already is the final text.
    Verbatim,
    Failed(ProviderError),
}

pub(super) struct Resolver {
    provider: Arc<dyn SecretsProvider>,
}

impl Resolver {
    pub(super) fn new(provider: Arc<dyn SecretsProvider>) -> Self {
        Self { provider }
    }

    pub(super) async fn resolve(&self, snapshot: &Snapshot) -> Resolution {
        match self.render(&snapshot.input, snapshot.text.expose()).await {
            Ok(Some(rendered)) => Resolution::Rendered(rendered),
            Ok(None) => Resolution::Verbatim,
            Err(e) => Resolution::Failed(e),
        }
    }

    async fn render(
        &self,
        input: &Input,
        content: &str,
    ) -> Result<Option<SecretString>, ProviderError> {
        let tpl = Template::parse(content, &*self.provider);

        if tpl.has_secrets() {
            let references = tpl.references();

            info!(
                source = %input,
                count = references.len(),
                "fetching secrets from template"
            );
            let secrets = self.provider.fetch_map(&references).await?;
            let rendered = tpl.render_with(|k| secrets.get(k).map(|s| s.expose_secret()));

            return Ok(Some(SecretString::from(rendered.into_owned())));
        }

        // Content that is nothing but one reference resolves as a whole.
        let Some(reference) = self.provider.parse(content.trim()) else {
            debug!(source = %input, "no resolvable secrets found; passing through");
            return Ok(None);
        };

        info!(source = %input, "fetching bare secret");
        let mut secrets = self
            .provider
            .fetch_map(std::slice::from_ref(&reference))
            .await?;

        let value = secrets.remove(&reference);
        if value.is_none() {
            warn!(
                source = %input,
                "provider returned success but secret value was missing"
            );
        }
        Ok(value)
    }
}
