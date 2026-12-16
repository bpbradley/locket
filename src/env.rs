//! Secret environment variable management, handling injection and resolution.
//!
//! This module bridges the gap between raw environment definitions (from `.env` files
//! or system env vars) and the `SecretsProvider`. It parses, detects secret references,
//! fetches them, and constructs a `HashMap` translating references to boxed SecretStrings,
//! which can be exposed by the caller for process injection.

use crate::binding::{Binding, BindingError, EnvKey, EnvKeyError, EnvSecret, Source, SourceReader};
use crate::path::{AbsolutePath, CanonicalPath};
use crate::provider::{SecretReference, SecretsProvider};
use crate::secrets::MemSize;
use crate::secrets::SecretError;
use crate::template::Template;
use secrecy::{ExposeSecret, SecretString};
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum EnvError {
    #[error("secret error: {0}")]
    Secret(#[from] SecretError),

    #[error("provider error: {0}")]
    Provider(#[from] crate::provider::ProviderError),

    #[error("dotenv parse error: {0}")]
    Parse(String),

    #[error("binding error: {0}")]
    Binding(#[from] BindingError),

    #[error("invalid variable name '{key}' in {file:?}: {source}")]
    InvalidKey {
        key: String,
        file: std::path::PathBuf,
        #[source]
        source: EnvKeyError,
    },

    #[error("task join error: {0}")]
    Join(#[from] tokio::task::JoinError),
}

/// One source of environment variables, with its disk path resolved.
#[derive(Clone)]
enum EnvInput {
    Inline { key: EnvKey, template: String },
    File { key: EnvKey, path: CanonicalPath },
    Dotenv(CanonicalPath),
}

/// The environment inputs of one invocation, in the order they apply.
///
/// Building a plan finds every configured file on disk. It needs no
/// provider and resolves nothing.
#[derive(Clone)]
pub struct EnvPlan {
    inputs: Vec<EnvInput>,
}

impl EnvPlan {
    pub fn new(secrets: Vec<EnvSecret>) -> Result<Self, EnvError> {
        let inputs = secrets
            .into_iter()
            .map(|secret| {
                Ok(match secret.into_binding() {
                    Binding::Bound {
                        dst,
                        src: Source::Inline(template),
                    } => EnvInput::Inline { key: dst, template },
                    Binding::Bound {
                        dst,
                        src: Source::Disk(path),
                    } => EnvInput::File {
                        key: dst,
                        path: path.canonicalize()?,
                    },
                    Binding::Anonymous(path) => EnvInput::Dotenv(path.canonicalize()?),
                })
            })
            .collect::<Result<_, EnvError>>()?;

        Ok(Self { inputs })
    }

    pub fn files(&self) -> impl Iterator<Item = &CanonicalPath> {
        self.inputs.iter().filter_map(|input| match input {
            EnvInput::File { path, .. } | EnvInput::Dotenv(path) => Some(path),
            EnvInput::Inline { .. } => None,
        })
    }

    /// Reads every input into raw, unresolved values. Later inputs
    /// override earlier ones.
    fn read(&self, limit: MemSize) -> Result<HashMap<EnvKey, String>, EnvError> {
        let mut values = HashMap::new();

        for input in &self.inputs {
            match input {
                EnvInput::Inline { key, template } => {
                    values.insert(key.clone(), template.clone());
                }
                EnvInput::File { key, path } => {
                    match SourceReader::disk(path).limit(limit).fetch()? {
                        Some(content) => {
                            values.insert(key.clone(), content.into_owned());
                        }
                        None => missing(path),
                    }
                }
                EnvInput::Dotenv(path) => {
                    let Some(content) = SourceReader::disk(path).limit(limit).fetch()? else {
                        missing(path);
                        continue;
                    };
                    let cursor = std::io::Cursor::new(content.as_bytes());
                    for item in dotenvy::from_read_iter(cursor) {
                        let (key, value) = item.map_err(|e| EnvError::Parse(e.to_string()))?;
                        let key = EnvKey::new(&key).map_err(|source| EnvError::InvalidKey {
                            key,
                            file: path.to_path_buf(),
                            source,
                        })?;
                        values.insert(key, value);
                    }
                }
            }
        }

        Ok(values)
    }
}

#[derive(Clone)]
pub struct EnvManager {
    plan: EnvPlan,
    provider: Arc<dyn SecretsProvider>,
    limit: MemSize,
}

/// Manages the resolution of secrets for process environments.
///
/// `EnvManager` is responsible for:
/// 1. Reading source files (like `.env` files).
/// 2. Parsing key-value pairs.
/// 3. Detecting secret references (e.g., `op://...`) within those values.
/// 4. Batch fetching the secrets from the provider.
/// 5. Returning a fully resolved map of environment variables safe for injection.
impl EnvManager {
    /// Create a new manager for a planned set of environment inputs.
    pub fn new(plan: EnvPlan, provider: Arc<dyn SecretsProvider>) -> Self {
        Self {
            plan,
            provider,
            limit: MemSize::MAX,
        }
    }

    /// Bound the size of file-backed sources.
    pub fn with_limit(mut self, limit: MemSize) -> Self {
        self.limit = limit;
        self
    }

    /// Returns a list of all file paths tracked by this manager.
    ///
    /// This is primarily used by the filesystem watcher to register watches
    /// on `.env` files, ensuring the process environment can be updated if the source changes.
    /// This will return all paths that were registered with the manager, even if they no longer exist.
    pub fn files(&self) -> Vec<AbsolutePath> {
        self.plan
            .files()
            .map(|path| AbsolutePath::from(path.clone()))
            .collect()
    }

    /// Checks if a specific path is tracked by this manager.
    pub fn tracks(&self, path: &AbsolutePath) -> bool {
        self.plan
            .files()
            .any(|file| file.as_path() == path.as_path())
    }

    /// Resolves the current environment state into a map of secure strings.
    ///
    /// This method performs I/O to read files and network requests to fetch secrets.
    /// This is done in two passes on the secret sources:
    /// 1. Reads all sources to build a map of raw values.
    /// 2. Scans raw values for templates, batches distinct secret keys,
    ///    and fetches them via the provider.
    ///
    /// The resolved content is returned as a map of `{ key -> SecretString }`.
    ///
    /// # Errors
    /// Returns `EnvError` if file reading fails, parsing fails, or the provider encounters an error.
    pub async fn resolve(&self) -> Result<HashMap<EnvKey, SecretString>, EnvError> {
        let plan = self.plan.clone();
        let limit = self.limit;
        let map = tokio::task::spawn_blocking(move || plan.read(limit)).await??;
        let mut references = HashSet::new();

        for v in map.values() {
            let tpl = Template::parse(v, &*self.provider);
            if tpl.has_secrets() {
                for r in tpl.references() {
                    references.insert(r);
                }
            } else if let Some(r) = self.provider.parse(v.trim()) {
                references.insert(r);
            }
        }

        if references.is_empty() {
            return Ok(wrap_all(map));
        }

        let ref_vec: Vec<SecretReference> = references.into_iter().collect();
        let secrets_map = self.provider.fetch_map(&ref_vec).await?;

        let mut result: HashMap<EnvKey, SecretString> = HashMap::with_capacity(map.len());

        for (k, v) in map {
            let tpl = Template::parse(&v, &*self.provider);

            if tpl.has_secrets() {
                let rendered = tpl.render_with(|k| secrets_map.get(k).map(|s| s.expose_secret()));
                result.insert(k, SecretString::new(rendered.into_owned().into()));
            } else {
                let trimmed = v.trim();
                if let Some(r) = self.provider.parse(trimmed)
                    && let Some(val) = secrets_map.get(&r)
                {
                    result.insert(k, val.clone());
                    continue;
                }
                result.insert(k, SecretString::new(v.into()));
            }
        }
        Ok(result)
    }
}

fn wrap_all(map: HashMap<EnvKey, String>) -> HashMap<EnvKey, SecretString> {
    map.into_iter()
        .map(|(k, v)| (k, SecretString::new(v.into())))
        .collect()
}

fn missing(path: &CanonicalPath) {
    tracing::warn!(source = %path, "env source missing; its variables are omitted");
}
