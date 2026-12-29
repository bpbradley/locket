//! Secret environment variable management, handling injection and resolution.
//!
//! This module bridges the gap between raw environment definitions (from `.env` files
//! or system env vars) and the `SecretsProvider`. It parses, detects secret references,
//! fetches them, and constructs a `HashMap` translating references to boxed SecretStrings,
//! which can be exposed by the caller for process injection.
//!
//! Dotenv files apply first, then named bindings (`KEY=text`,
//! `KEY=@file`), each group in list order. The last value for a key wins.
//!
//! Every file must exist at startup. While a command is watched, a file
//! that disappears stops contributing until it returns.

use crate::binding::{Binding, BindingError, EnvKey, EnvKeyError, EnvSecret, Source};
use crate::path::{AbsolutePath, CanonicalPath};
use crate::provider::{SecretReference, SecretsProvider};
use crate::secrets::MemSize;
use crate::secrets::SecretError;
use crate::source::{self, ResolvedFile};
use crate::template::Template;
use secrecy::{ExposeSecret, SecretString};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum EnvError {
    #[error("secret error: {0}")]
    Secret(#[from] SecretError),

    #[error("provider error: {0}")]
    Provider(#[from] crate::provider::ProviderError),

    #[error("invalid dotenv syntax in {file:?}, at character {index} of the offending line")]
    Syntax {
        file: std::path::PathBuf,
        index: usize,
    },

    #[error("binding error: {0}")]
    Binding(#[from] BindingError),

    #[error("invalid name for variable {position} of {file:?}: {source}")]
    InvalidKey {
        /// Counted from 1 among the variables of the file. The name is left
        /// out: a line of a value that spans lines can pass for a variable.
        position: usize,
        file: std::path::PathBuf,
        #[source]
        source: EnvKeyError,
    },

    #[error("task join error: {0}")]
    Join(#[from] tokio::task::JoinError),
}

enum NamedSource {
    Inline(String),
    File(CanonicalPath),
}

/// What a missing planned file means when it is read.
#[derive(Clone, Copy)]
enum Absence {
    Fatal,
    Tolerated,
}

impl Absence {
    fn read(
        self,
        path: &CanonicalPath,
        limit: MemSize,
    ) -> Result<Option<SecretString>, SecretError> {
        match (source::read(path, limit), self) {
            (Ok(content), _) => Ok(Some(SecretString::from(content))),
            (Err(SecretError::SourceMissing(_)), Self::Tolerated) => {
                tracing::warn!(source = %path, "env source is gone; its variables are omitted");
                Ok(None)
            }
            (Err(e), _) => Err(e),
        }
    }
}

/// The files read for one resolution. Each is read once, so every variable
/// taken from a file sees the same content.
struct Reading<'a> {
    limit: MemSize,
    absence: Absence,
    files: HashMap<&'a CanonicalPath, Option<SecretString>>,
}

impl<'a> Reading<'a> {
    fn new(limit: MemSize, absence: Absence) -> Self {
        Self {
            limit,
            absence,
            files: HashMap::new(),
        }
    }

    fn of(&mut self, path: &'a CanonicalPath) -> Result<Option<&SecretString>, SecretError> {
        let content = match self.files.entry(path) {
            Entry::Occupied(read) => read.into_mut(),
            Entry::Vacant(unread) => unread.insert(self.absence.read(path, self.limit)?),
        };
        Ok(content.as_ref())
    }
}

/// Building a plan looks up every configured file. It needs no provider.
pub struct EnvPlan {
    dotenv: Vec<CanonicalPath>,
    named: Vec<(EnvKey, NamedSource)>,
}

impl EnvPlan {
    pub fn new(inputs: Vec<EnvSecret>) -> Result<Self, EnvError> {
        let mut plan = Self {
            dotenv: Vec::new(),
            named: Vec::new(),
        };

        for input in inputs {
            match input.into_binding() {
                Binding::Anonymous(path) => {
                    plan.dotenv.push(ResolvedFile::find(&path)?.into_path())
                }
                Binding::Bound {
                    dst,
                    src: Source::Inline(template),
                } => plan.named.push((dst, NamedSource::Inline(template))),
                Binding::Bound {
                    dst,
                    src: Source::Disk(path),
                } => {
                    let file = ResolvedFile::find(&path)?.into_path();
                    plan.named.push((dst, NamedSource::File(file)));
                }
            }
        }

        Ok(plan)
    }

    pub fn files(&self) -> impl Iterator<Item = &CanonicalPath> {
        let named = self.named.iter().filter_map(|(_, source)| match source {
            NamedSource::File(path) => Some(path),
            NamedSource::Inline(_) => None,
        });
        self.dotenv.iter().chain(named)
    }

    /// Raw values can be literal secrets, so they and the text of every
    /// file read are wiped on drop.
    fn read(
        &self,
        limit: MemSize,
        absence: Absence,
    ) -> Result<HashMap<EnvKey, SecretString>, EnvError> {
        let mut reading = Reading::new(limit, absence);
        let mut values = HashMap::new();

        for path in &self.dotenv {
            let Some(content) = reading.of(path)? else {
                continue;
            };
            let items = dotenvy::from_read_iter(content.expose_secret().as_bytes());
            for (position, item) in (1..).zip(items) {
                let (key, value) = item.map_err(|e| syntax_error(path, e))?;
                let key = EnvKey::new(&key).map_err(|source| EnvError::InvalidKey {
                    position,
                    file: path.to_path_buf(),
                    source,
                })?;
                values.insert(key, SecretString::from(value));
            }
        }

        for (key, source) in &self.named {
            let value = match source {
                NamedSource::Inline(template) => Some(SecretString::from(template.clone())),
                NamedSource::File(path) => reading.of(path)?.cloned(),
            };
            if let Some(value) = value {
                values.insert(key.clone(), value);
            }
        }

        Ok(values)
    }
}

#[derive(Clone)]
pub struct EnvManager {
    plan: Arc<EnvPlan>,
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
    /// Files are read up to the default size limit.
    pub fn new(plan: EnvPlan, provider: Arc<dyn SecretsProvider>) -> Self {
        Self {
            plan: Arc::new(plan),
            provider,
            limit: MemSize::default(),
        }
    }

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

    /// Whether a change at `path` can change what a planned file reads:
    /// the file itself, or a directory above it that was moved or removed.
    pub fn tracks(&self, path: &AbsolutePath) -> bool {
        self.plan.files().any(|file| file.starts_with(path))
    }

    /// Every planned file must be readable.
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
        self.resolve_with(Absence::Fatal).await
    }

    /// A file that has disappeared contributes nothing.
    pub async fn reload(&self) -> Result<HashMap<EnvKey, SecretString>, EnvError> {
        self.resolve_with(Absence::Tolerated).await
    }

    async fn resolve_with(
        &self,
        absence: Absence,
    ) -> Result<HashMap<EnvKey, SecretString>, EnvError> {
        let plan = self.plan.clone();
        let limit = self.limit;
        let map = tokio::task::spawn_blocking(move || plan.read(limit, absence)).await??;
        let mut references = HashSet::new();

        for v in map.values().map(ExposeSecret::expose_secret) {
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
            return Ok(map);
        }

        let ref_vec: Vec<SecretReference> = references.into_iter().collect();
        let secrets_map = self.provider.fetch_map(&ref_vec).await?;

        let mut result: HashMap<EnvKey, SecretString> = HashMap::with_capacity(map.len());

        for (k, raw) in map {
            let v = raw.expose_secret();
            let tpl = Template::parse(v, &*self.provider);

            let resolved = if tpl.has_secrets() {
                let rendered = tpl.render_with(|k| secrets_map.get(k).map(|s| s.expose_secret()));
                Some(SecretString::from(rendered.into_owned()))
            } else {
                self.provider
                    .parse(v.trim())
                    .and_then(|r| secrets_map.get(&r).cloned())
            };
            result.insert(k, resolved.unwrap_or(raw));
        }
        Ok(result)
    }
}

/// Reports a dotenv failure without the offending line, which `dotenvy`
/// includes in its own message and which can hold a secret.
fn syntax_error(file: &CanonicalPath, error: dotenvy::Error) -> EnvError {
    match error {
        dotenvy::Error::LineParse(_, index) => EnvError::Syntax {
            file: file.to_path_buf(),
            index,
        },
        dotenvy::Error::Io(e) => SecretError::Io(e).into(),
        _ => SecretError::Parse(format!("could not read dotenv file {file}")).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Fixture, MockProvider};
    use std::collections::BTreeMap;

    fn manager(fx: &Fixture, inputs: &[&str]) -> EnvManager {
        let inputs = inputs
            .iter()
            .map(|input| fx.expand(input).parse().unwrap())
            .collect();
        EnvManager::new(
            EnvPlan::new(inputs).unwrap(),
            Arc::new(MockProvider::default()),
        )
    }

    fn exposed(resolved: HashMap<EnvKey, SecretString>) -> BTreeMap<String, String> {
        resolved
            .into_iter()
            .map(|(key, value)| (key.as_ref().to_string(), value.expose_secret().to_string()))
            .collect()
    }

    fn expected<const N: usize>(entries: [(&str, &str); N]) -> BTreeMap<String, String> {
        entries.map(|(k, v)| (k.to_string(), v.to_string())).into()
    }

    #[tokio::test]
    async fn a_file_removed_during_a_watch_yields_to_earlier_inputs_until_it_returns() {
        let fx = Fixture::new();
        fx.write("a.env", "FOO=a\nONLY_A=1\n");
        let b = fx.write("b.env", "FOO=first\nONLY_B=1\nFOO=b\n");
        let value = fx.write("value", "from a file");
        let env = manager(
            &fx,
            &["@{root}/a.env", "@{root}/b.env", "NAMED=@{root}/value"],
        );
        let complete = expected([
            ("FOO", "b"),
            ("ONLY_A", "1"),
            ("ONLY_B", "1"),
            ("NAMED", "from a file"),
        ]);
        assert_eq!(exposed(env.resolve().await.unwrap()), complete);

        std::fs::remove_file(&b).unwrap();
        std::fs::remove_file(&value).unwrap();

        assert_eq!(
            exposed(env.reload().await.unwrap()),
            expected([("FOO", "a"), ("ONLY_A", "1")])
        );
        assert!(matches!(
            env.resolve().await,
            Err(EnvError::Secret(SecretError::SourceMissing(_)))
        ));

        fx.write("b.env", "FOO=first\nONLY_B=1\nFOO=b\n");
        fx.write("value", "from a file");
        assert_eq!(exposed(env.reload().await.unwrap()), complete);
    }

    #[test]
    fn a_change_at_a_directory_above_a_file_counts_for_the_file() {
        let fx = Fixture::new();
        fx.write("conf/app.env", "FOO=a\n");
        let env = manager(&fx, &["@{root}/conf/app.env"]);
        let root = fx.root().canonicalize().unwrap();
        let tracked = |path: &str| env.tracks(&AbsolutePath::new(root.join(path)));

        assert!(tracked("conf/app.env"));
        assert!(tracked("conf"));
        assert!(!tracked("conf/app.env.bak"));
        assert!(!tracked("con"));
    }

    #[tokio::test]
    async fn variables_taken_from_one_file_share_one_reading_of_it() {
        // The kernel answers every read of this file with a new value.
        let changing = "/proc/sys/kernel/random/uuid";
        let env = manager(
            &Fixture::new(),
            &[
                &format!("FIRST=@{changing}"),
                &format!("SECOND=@{changing}"),
            ],
        );

        let resolved = exposed(env.resolve().await.unwrap());

        assert_eq!(resolved["FIRST"], resolved["SECOND"]);
    }

    #[tokio::test]
    async fn unusable_dotenv_files_are_errors_that_do_not_quote_their_content() {
        let fx = Fixture::new();
        fx.write("syntax.env", "GOOD=1\nBAD='inline-marker\n");
        fx.write("key.env", "GOOD=1\nmarker.in.name=inline-marker\n");
        fx.write("large.env", "FOO=inline-marker\n");

        let syntax = manager(&fx, &["@{root}/syntax.env"]).resolve().await;
        let key = manager(&fx, &["@{root}/key.env"]).resolve().await;
        let large = manager(&fx, &["@{root}/large.env"])
            .with_limit(MemSize::new(8))
            .resolve()
            .await;

        assert!(matches!(syntax, Err(EnvError::Syntax { .. })), "{syntax:?}");
        assert!(
            matches!(key, Err(EnvError::InvalidKey { position: 2, .. })),
            "{key:?}"
        );
        assert!(
            matches!(
                large,
                Err(EnvError::Secret(SecretError::SourceTooLarge {
                    limit: 8,
                    ..
                }))
            ),
            "{large:?}"
        );
        for result in [syntax, key, large] {
            let error = result.unwrap_err();
            let report = format!("{error} {error:?}");
            assert!(!report.contains("marker"), "{report}");
        }
    }
}
