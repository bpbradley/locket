//! Test support shared across the crate's unit tests.

use crate::binding::FileSecret;
use crate::path::AbsolutePath;
use crate::provider::{ProviderError, ReferenceParser, SecretReference, SecretsProvider};
use crate::secrets::SecretManagerConfig;
use async_trait::async_trait;
use secrecy::SecretString;
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// Serves a fixed map of `test:` references, counts fetches and can
/// simulate an outage, or a server that never answers.
#[derive(Debug, Default)]
pub struct MockProvider {
    values: HashMap<String, SecretString>,
    fetch_calls: AtomicUsize,
    references_requested: AtomicUsize,
    outage: AtomicBool,
    silent: AtomicBool,
}

impl MockProvider {
    pub fn new<'a>(values: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        Self {
            values: values
                .into_iter()
                .map(|(k, v)| (k.to_string(), SecretString::new(v.into())))
                .collect(),
            ..Self::default()
        }
    }

    pub fn set_outage(&self, outage: bool) {
        self.outage.store(outage, Ordering::SeqCst);
    }

    pub fn set_silent(&self, silent: bool) {
        self.silent.store(silent, Ordering::SeqCst);
    }

    /// Number of `fetch_map` calls received, including failed ones.
    pub fn fetch_calls(&self) -> usize {
        self.fetch_calls.load(Ordering::SeqCst)
    }

    pub async fn asked(&self, calls: usize) {
        while self.fetch_calls() < calls {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    pub fn references_requested(&self) -> usize {
        self.references_requested.load(Ordering::SeqCst)
    }
}

impl ReferenceParser for MockProvider {
    fn parse(&self, raw: &str) -> Option<SecretReference> {
        raw.starts_with("test:")
            .then(|| SecretReference::Mock(raw.to_string()))
    }
}

#[async_trait]
impl SecretsProvider for MockProvider {
    async fn fetch_map(
        &self,
        references: &[SecretReference],
    ) -> Result<HashMap<SecretReference, SecretString>, ProviderError> {
        self.fetch_calls.fetch_add(1, Ordering::SeqCst);
        self.references_requested
            .fetch_add(references.len(), Ordering::SeqCst);

        if self.silent.load(Ordering::SeqCst) {
            return std::future::pending().await;
        }
        if self.outage.load(Ordering::SeqCst) {
            return Err(ProviderError::Network("mock provider outage".into()));
        }

        references
            .iter()
            .filter_map(|reference| match reference {
                SecretReference::Mock(key) => Some((reference, key)),
                #[allow(unreachable_patterns)]
                _ => None,
            })
            .map(|(reference, key)| {
                self.values
                    .get(key)
                    .map(|value| (reference.clone(), value.clone()))
                    .ok_or_else(|| ProviderError::NotFound(key.clone()))
            })
            .collect()
    }
}

pub struct Fixture {
    root: PathBuf,
    _tmp: tempfile::TempDir,
}

impl Fixture {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().expect("create fixture directory");
        let root = tmp
            .path()
            .canonicalize()
            .expect("canonicalize fixture directory");
        std::fs::create_dir(root.join("templates")).expect("create templates directory");
        Self { root, _tmp: tmp }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Not created up front, so tests observe whether injection creates it.
    pub fn out(&self) -> PathBuf {
        self.root.join("out")
    }

    pub fn write(&self, rel: impl AsRef<Path>, content: impl AsRef<[u8]>) -> PathBuf {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create fixture parent directory");
        }
        std::fs::write(&path, content).expect("write fixture file");
        path
    }

    pub fn template(&self, rel: impl AsRef<Path>, content: impl AsRef<[u8]>) -> PathBuf {
        self.write(Path::new("templates").join(rel), content)
    }

    /// `{root}` in a binding expands to the fixture root.
    pub fn config(&self, bindings: &[&str]) -> SecretManagerConfig {
        SecretManagerConfig {
            secrets: bindings.iter().map(|b| self.binding(b)).collect(),
            out: AbsolutePath::new(self.out()),
            ..SecretManagerConfig::default()
        }
    }

    pub fn binding(&self, binding: &str) -> FileSecret {
        self.expand(binding)
            .parse()
            .unwrap_or_else(|e| panic!("binding '{binding}' must parse: {e}"))
    }

    pub fn expand(&self, text: &str) -> String {
        text.replace("{root}", &self.root.to_string_lossy())
    }

    /// Keyed by path relative to the output directory. Empty when the
    /// directory is missing.
    pub fn outputs(&self) -> BTreeMap<String, String> {
        Self::tree(&self.out())
    }

    pub fn tree(dir: &Path) -> BTreeMap<String, String> {
        walkdir::WalkDir::new(dir)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_file())
            .map(|entry| {
                let rel = entry
                    .path()
                    .strip_prefix(dir)
                    .expect("walked entries are inside their root")
                    .to_string_lossy()
                    .into_owned();
                let content =
                    std::fs::read_to_string(entry.path()).expect("read fixture output file");
                (rel, content)
            })
            .collect()
    }
}

impl Default for Fixture {
    fn default() -> Self {
        Self::new()
    }
}

pub fn tree<'a>(entries: impl IntoIterator<Item = (&'a str, &'a str)>) -> BTreeMap<String, String> {
    entries
        .into_iter()
        .map(|(path, content)| (path.to_string(), content.to_string()))
        .collect()
}

/// Waits for `path` to hold `expected`, or to be gone when `expected` is
/// `None`. For tests that watch the work of another task or process.
pub async fn wait_for_content(path: &Path, expected: Option<&str>) {
    let read = || std::fs::read_to_string(path).ok();
    for _ in 0..200 {
        if read().as_deref() == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!(
        "{path:?} never became {expected:?}, last content: {:?}",
        read()
    );
}

static ENV_LOCK: Mutex<()> = Mutex::new(());

/// Process environment overrides for the lifetime of the guard.
///
/// Every test that parses the CLI must hold one, even to set nothing: clap
/// reads the process environment, and the guard serializes those tests.
pub struct EnvGuard {
    saved: Vec<(String, Option<OsString>)>,
    _lock: MutexGuard<'static, ()>,
}

impl EnvGuard {
    pub fn new(vars: &[(&str, &str)], cleared: &[impl AsRef<str>]) -> Self {
        let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut saved = Vec::with_capacity(vars.len() + cleared.len());

        for key in cleared.iter().map(AsRef::as_ref) {
            saved.push((key.to_string(), std::env::var_os(key)));
            // SAFETY: ENV_LOCK serializes every test that mutates the
            // environment, and the standard library synchronizes its own
            // readers against these writes.
            unsafe { std::env::remove_var(key) };
        }
        for (key, value) in vars {
            saved.push((key.to_string(), std::env::var_os(key)));
            // SAFETY: as above.
            unsafe { std::env::set_var(key, value) };
        }

        Self { saved, _lock: lock }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, value) in self.saved.drain(..).rev() {
            // SAFETY: the guard still holds ENV_LOCK.
            match value {
                Some(value) => unsafe { std::env::set_var(&key, value) },
                None => unsafe { std::env::remove_var(&key) },
            }
        }
    }
}
