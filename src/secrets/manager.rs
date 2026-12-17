//! Secret file management.
//!
//! This module defines the `SecretFileManager`, which is responsible for
//! managing secret files based on file-backed templates containing secret references.

use crate::binding::{Binding, DestKind, FileSecret, Source};
use crate::events::{EventHandler, FsEvent, HandlerError};
use crate::path::{AbsolutePath, CanonicalPath, ConfinedPath};
use crate::provider::{ProviderError, SecretsProvider};
use crate::secrets::config::{InjectFailurePolicy, SecretManagerConfig};
use crate::secrets::file::{FileSource, SecretFile};
use crate::secrets::footprint::Footprint;
use crate::secrets::registry::{PathMapping, Removed, SecretFileRegistry};
use crate::secrets::{MemSize, SecretError};
use crate::source::{self, ResolvedFile, ResolvedSource};
use crate::template::Template;
use crate::write;
use async_trait::async_trait;
use secrecy::ExposeSecret;
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{debug, info, warn};

/// What the configured bindings materialize to at runtime.
///
/// Bindings lower into three classes: inline sources become literal files,
/// disk file sources become pinned files,
/// and disk directory sources become registry mappings.
struct LoweredBindings {
    literals: Vec<SecretFile>,
    pinned: Vec<SecretFile>,
    mappings: Vec<PathMapping>,
}

impl LoweredBindings {
    fn new(
        secrets: &[FileSecret],
        out: &AbsolutePath,
        max_file_size: MemSize,
    ) -> Result<Self, SecretError> {
        let lowered = Self::lower(secrets, out, max_file_size)?;
        lowered.validate_distinct_sources()?;
        Ok(lowered)
    }

    fn lower(
        secrets: &[FileSecret],
        out: &AbsolutePath,
        max_file_size: MemSize,
    ) -> Result<Self, SecretError> {
        let mut lowered = Self {
            literals: Vec::new(),
            pinned: Vec::new(),
            mappings: Vec::new(),
        };

        for secret in secrets {
            match secret.binding() {
                Binding::Bound {
                    dst,
                    src: Source::Inline(template),
                } => lowered
                    .literals
                    .push(SecretFile::literal(template.clone(), dst.as_file(out))),
                Binding::Bound {
                    dst,
                    src: Source::Disk(path),
                } => match ResolvedSource::find(path)? {
                    ResolvedSource::Directory(dir) => lowered
                        .mappings
                        .push(PathMapping::new(dir.into_path(), dst.as_dir(out))),
                    ResolvedSource::File(file) => {
                        let dest = match dst.kind() {
                            DestKind::File => dst.as_file(out),
                            DestKind::Dir => named_in(&dst.as_dir(out), &file)?,
                        };
                        lowered.pin(file, dest, max_file_size);
                    }
                },
                Binding::Anonymous(path) => {
                    let root = ConfinedPath::root_dir(out.clone());
                    match ResolvedSource::find(path)? {
                        ResolvedSource::Directory(dir) => lowered
                            .mappings
                            .push(PathMapping::new(dir.into_path(), root)),
                        ResolvedSource::File(file) => {
                            let dest = named_in(&root, &file)?;
                            lowered.pin(file, dest, max_file_size);
                        }
                    }
                }
            }
        }

        Ok(lowered)
    }

    fn pin(&mut self, file: ResolvedFile, dest: ConfinedPath, max_file_size: MemSize) {
        self.pinned
            .push(SecretFile::from_file(file.into_path(), dest, max_file_size));
    }

    /// Rejects two bindings sharing one source path.
    ///
    /// The registry resolves a source to a single destination (pinned files
    /// are keyed by source, directory mappings by longest prefix), so a
    /// duplicated source would silently drop one binding instead of fanning
    /// out.
    fn validate_distinct_sources(&self) -> Result<(), SecretError> {
        let mut seen: std::collections::HashMap<&std::path::Path, &AbsolutePath> =
            std::collections::HashMap::new();

        let pinned = self
            .pinned
            .iter()
            .filter_map(|f| f.source().path().map(|p| (p.as_path(), f.dest())));
        let mapped = self.mappings.iter().map(|m| (m.src().as_path(), m.dst()));

        for (src, dst) in pinned.chain(mapped) {
            if let Some(first) = seen.insert(src, dst) {
                return Err(SecretError::SourceConflict {
                    src: src.to_path_buf(),
                    first: first.to_path_buf(),
                    second: dst.to_path_buf(),
                });
            }
        }
        Ok(())
    }
}

/// The destination of `file` inside the directory `dir`, under the name it
/// was configured with.
fn named_in(dir: &ConfinedPath, file: &ResolvedFile) -> Result<ConfinedPath, SecretError> {
    let name = file.name()?;
    dir.join(Path::new(name)).ok_or_else(|| {
        SecretError::Parse(format!("Could not derive a valid filename from {name:?}"))
    })
}

/// Building a plan reads the configured sources but needs no provider and
/// writes nothing.
pub(crate) struct InjectionPlan {
    config: SecretManagerConfig,
    registry: SecretFileRegistry,
    literals: Vec<SecretFile>,
    footprint: Footprint,
}

impl InjectionPlan {
    pub(crate) fn new(config: SecretManagerConfig) -> Result<Self, SecretError> {
        let lowered = LoweredBindings::new(&config.secrets, &config.out, config.max_file_size)?;

        let mut footprint = Footprint::default();
        // Only template directories conflict with the unused output root,
        // so without any there is no reason to look it up.
        if !lowered.mappings.is_empty() {
            footprint.reserve(&config.out)?;
        }
        for mapping in &lowered.mappings {
            footprint.read_tree(mapping.src())?;
            footprint.write_tree(mapping.dst())?;
        }
        for source in lowered.pinned.iter().filter_map(|f| f.source().path()) {
            footprint.read_file(source)?;
        }

        let registry =
            SecretFileRegistry::new(lowered.mappings, lowered.pinned, config.max_file_size);
        for file in registry.iter().chain(&lowered.literals) {
            footprint.write_file(file.dest(), format!("File({})", file.source().label()))?;
        }

        Ok(Self {
            config,
            registry,
            literals: lowered.literals,
            footprint,
        })
    }

    /// Rejects the plan if it writes over `inputs`, files the same
    /// invocation reads for another purpose.
    #[cfg(feature = "exec")]
    pub(crate) fn protect<'a>(
        mut self,
        inputs: impl IntoIterator<Item = &'a CanonicalPath>,
    ) -> Result<Self, SecretError> {
        for input in inputs {
            self.footprint.read_file(input)?;
        }
        Ok(self)
    }

    /// Rejects the plan if `file`, which the same invocation writes for
    /// `purpose`, would land on one of the plan's inputs or outputs.
    pub(crate) fn claim(mut self, file: &AbsolutePath, purpose: &str) -> Result<Self, SecretError> {
        self.footprint.write_file(file, purpose)?;
        Ok(self)
    }
}

/// Manager for secret files, responsible for resolving and materializing secrets
/// based on templates and secret references.
///
/// It maintains a registry of secret files, handles file system events,
/// and interacts with a secrets provider to fetch secret values.
pub struct SecretFileManager {
    config: SecretManagerConfig,
    registry: SecretFileRegistry,
    literals: Vec<SecretFile>,
    provider: Arc<dyn SecretsProvider>,
}

impl SecretFileManager {
    pub fn new(
        config: SecretManagerConfig,
        provider: Arc<dyn SecretsProvider>,
    ) -> Result<Self, SecretError> {
        Ok(Self::from_plan(InjectionPlan::new(config)?, provider))
    }

    pub(crate) fn from_plan(plan: InjectionPlan, provider: Arc<dyn SecretsProvider>) -> Self {
        Self {
            config: plan.config,
            registry: plan.registry,
            literals: plan.literals,
            provider,
        }
    }

    pub fn iter_secrets(&self) -> impl Iterator<Item = &SecretFile> {
        self.registry.iter().chain(self.literals.iter())
    }

    pub fn config(&self) -> &SecretManagerConfig {
        &self.config
    }

    pub fn sources(&self) -> Vec<AbsolutePath> {
        let pinned = self
            .registry
            .iter()
            .filter_map(|f| f.source().path().map(|p| AbsolutePath::from(p.clone())));
        let mapped = self
            .registry
            .mappings()
            .iter()
            .map(|m| AbsolutePath::from(m.src().clone()));

        pinned.chain(mapped).collect()
    }

    /// Reads the content of `file` exactly once.
    async fn snapshot<'a>(&self, file: &'a SecretFile) -> Result<Cow<'a, str>, SecretError> {
        match file.source() {
            FileSource::Inline(template) => Ok(Cow::Borrowed(template)),
            FileSource::Disk(path) => {
                let (path, limit) = (path.clone(), file.max_size());
                let content =
                    tokio::task::spawn_blocking(move || source::read(&path, limit)).await??;
                Ok(Cow::Owned(content))
            }
        }
    }

    /// Resolves the references in `content` through the provider.
    async fn render<'a>(
        &self,
        dest: &AbsolutePath,
        content: &'a str,
    ) -> Result<Cow<'a, str>, ProviderError> {
        let tpl = Template::parse(content, &*self.provider);

        if tpl.has_secrets() {
            let references = tpl.references();

            info!(
                ?dest,
                count = references.len(),
                "fetching secrets from template"
            );
            let secrets = self.provider.fetch_map(&references).await?;

            return Ok(tpl.render_with(|k| secrets.get(k).map(|s| s.expose_secret())));
        }

        // Content that is nothing but one reference resolves as a whole.
        let Some(reference) = self.provider.parse(content.trim()) else {
            debug!(?dest, "no resolvable secrets found; passing through");
            return Ok(Cow::Borrowed(content));
        };

        info!(?dest, "fetching bare secret");
        let secrets = self
            .provider
            .fetch_map(std::slice::from_ref(&reference))
            .await?;

        match secrets.get(&reference) {
            Some(value) => Ok(Cow::Owned(value.expose_secret().to_string())),
            None => {
                warn!(
                    ?dest,
                    "provider returned success but secret value was missing"
                );
                Ok(Cow::Borrowed(content))
            }
        }
    }

    pub async fn materialize(&self, file: &SecretFile, content: String) -> Result<(), SecretError> {
        let writer = self.config.writer.clone();
        let dest = file.output().clone();
        let bytes = content.into_bytes();

        tokio::task::spawn_blocking(move || writer.atomic_write(&dest, &bytes)).await??;

        Ok(())
    }

    /// Reads, resolves and publishes one file.
    ///
    /// Under the passthrough policy a provider failure publishes the
    /// snapshot that was just read, unresolved. No other failure publishes
    /// raw content, and the source is never read a second time.
    async fn inject(&self, file: &SecretFile) -> Result<(), SecretError> {
        let raw = self.snapshot(file).await?;

        let content = match self.render(file.dest(), &raw).await {
            Ok(rendered) => rendered,
            Err(e) if self.config.inject_failure_policy == InjectFailurePolicy::Passthrough => {
                warn!(
                    src = %file.source().label(),
                    dst = ?file.dest(),
                    error = %e,
                    "provider resolution failed; policy=passthrough, publishing the source unresolved"
                );
                Cow::Borrowed(raw.as_ref())
            }
            Err(e) => return Err(e.into()),
        };

        self.materialize(file, content.into_owned()).await
    }

    pub async fn process(&self, file: &SecretFile) -> Result<(), SecretError> {
        match self.inject(file).await {
            Err(e) if self.config.inject_failure_policy == InjectFailurePolicy::Ignore => {
                warn!(src = %file.source().label(), dst = ?file.dest(), error = %e, "injection failed; ignoring");
                Ok(())
            }
            result => result,
        }
    }

    pub async fn inject_all(&self) -> Result<(), SecretError> {
        for file in self.iter_secrets() {
            self.process(file).await?;
        }
        Ok(())
    }

    /// Stops tracking `src` and removes what it published.
    async fn handle_remove(&mut self, src: AbsolutePath) -> Result<(), SecretError> {
        let removed = self.registry.remove(&src);
        if removed.is_empty() {
            debug!(
                ?src,
                "event: path removed but no secrets were tracked there"
            );
            return Ok(());
        }

        tokio::task::spawn_blocking(move || {
            for Removed { file, keep } in removed {
                write::remove(file.output(), &keep)?;
                debug!("event: removed secret file: {:?}", file.dest());
            }
            Ok(())
        })
        .await?
    }

    /// A moved source is published again from its new place. Outputs are
    /// never renamed. that would need the old and the new destination to be
    /// confined together, and a fresh write already is.
    async fn handle_move(
        &mut self,
        old: AbsolutePath,
        new: CanonicalPath,
    ) -> Result<(), SecretError> {
        debug!(?old, ?new, "source moved; removing and writing again");
        self.handle_remove(old).await?;
        self.handle_write(new).await
    }

    async fn handle_write(&mut self, src: CanonicalPath) -> Result<(), SecretError> {
        if src.is_dir() {
            debug!(?src, "directory write event; scanning for children");
            let entries: Vec<PathBuf> = walkdir::WalkDir::new(&src)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file())
                .map(|e| e.path().to_path_buf())
                .collect();

            for entry in entries {
                if let Ok(canon_entry) = CanonicalPath::try_new(entry) {
                    // Pinning is required for async recursion
                    Box::pin(self.handle_write(canon_entry)).await?;
                }
            }
            return Ok(());
        }

        let Some(file) = self.registry.upsert(src.into())? else {
            return Ok(());
        };

        match self.process(&file).await {
            // Events are handled after the fact, so the file can be gone
            // again. Its removal arrives as an event of its own.
            Err(SecretError::SourceMissing(path)) => {
                debug!(?path, "source vanished before it was read; ignoring");
                Ok(())
            }
            result => result,
        }
    }
}

/// File system watch handler for SecretFileManager.
///
/// It responds to file system events by updating or removing
/// the corresponding secret files as needed. Its purpose is to
/// reflect changes in template source files to the managed secret files.
/// Where a changed path leads.
///
/// A link that shows up beneath a source is skipped, the same way a scan
/// skips it. only a link that was configured is followed, and that is decided
/// when the plan is built.
fn followed(changed: &AbsolutePath) -> Option<CanonicalPath> {
    let is_link = changed
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.file_type().is_symlink());
    if is_link {
        debug!(?changed, "event for a symbolic link; ignoring");
        return None;
    }
    changed
        .canonicalize()
        .inspect_err(|e| debug!(?changed, "event for a missing path; ignoring: {e}"))
        .ok()
}

#[async_trait]
impl EventHandler for SecretFileManager {
    fn paths(&self) -> Vec<AbsolutePath> {
        self.sources()
    }

    async fn handle(&mut self, events: Vec<FsEvent>) -> Result<(), HandlerError> {
        for event in events {
            let result = match event {
                FsEvent::Write(src) => match followed(&src) {
                    Some(canon) => self.handle_write(canon).await,
                    None => Ok(()),
                },
                FsEvent::Remove(src) => self.handle_remove(src).await,

                // A destination that is missing, or a link, leaves only the
                // old place to deal with.
                FsEvent::Move { from, to } => match followed(&to) {
                    Some(new_canon) => self.handle_move(from, new_canon).await,
                    None => self.handle_remove(from).await,
                },
            };

            if let Err(e) = result {
                warn!(error = ?e, "failed to process fs event");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::MemSize;
    use std::path::Path;
    use std::str::FromStr;

    #[test]
    fn lowering_resolves_destinations() {
        let tmp = tempfile::tempdir().unwrap();
        for name in ["key_a.pem", "key_b.pem", "key_c.pem"] {
            std::fs::write(tmp.path().join(name), "content").unwrap();
        }
        let dir_a = tmp.path().join("templates_a");
        let dir_b = tmp.path().join("templates_b");
        std::fs::create_dir(&dir_a).unwrap();
        std::fs::create_dir(&dir_b).unwrap();

        let out = AbsolutePath::new("/out");
        let secrets: Vec<FileSecret> = [
            "db/db_pass={{ bao://x }}".to_string(),
            format!("app/=@{}", tmp.path().join("key_a.pem").display()),
            format!("/exact/key=@{}", tmp.path().join("key_b.pem").display()),
            format!("mapped/=@{}/", dir_a.display()),
            format!("@{}", tmp.path().join("key_c.pem").display()),
            format!("@{}/", dir_b.display()),
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();

        let plan = LoweredBindings::new(&secrets, &out, MemSize::default()).unwrap();

        let literal_dests: Vec<&Path> = plan.literals.iter().map(|f| f.dest().as_path()).collect();
        assert_eq!(literal_dests, vec![Path::new("/out/db/db_pass")]);

        let pinned_dests: Vec<&Path> = plan.pinned.iter().map(|f| f.dest().as_path()).collect();
        assert_eq!(
            pinned_dests,
            vec![
                Path::new("/out/app/key_a.pem"), // file into dir dest keeps its name
                Path::new("/exact/key"),
                Path::new("/out/key_c.pem"), // anonymous derives its name
            ]
        );

        let mapping_dsts: Vec<&Path> = plan.mappings.iter().map(|m| m.dst().as_path()).collect();
        assert_eq!(
            mapping_dsts,
            vec![Path::new("/out/mapped"), Path::new("/out")]
        );
    }

    #[test]
    fn duplicate_source_is_rejected_loudly() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("key.pem");
        std::fs::write(&file, "content").unwrap();

        let out = AbsolutePath::new("/out");
        let secrets: Vec<FileSecret> = [
            format!("auth_key=@{}", file.display()),
            format!("@{}", file.display()),
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();

        assert!(matches!(
            LoweredBindings::new(&secrets, &out, MemSize::default()),
            Err(SecretError::SourceConflict { .. })
        ));
    }

    #[test]
    fn structure_rejects_absolute_dest_inside_mapped_source() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("templates");
        std::fs::create_dir(&dir).unwrap();

        let inside = format!("{}/generated={{{{ bao://x }}}}", dir.display());
        let config = SecretManagerConfig {
            secrets: [format!("mapped/=@{}/", dir.display()), inside]
                .iter()
                .map(|s| s.parse().unwrap())
                .collect(),
            out: AbsolutePath::new("/out"),
            ..SecretManagerConfig::default()
        };

        assert!(matches!(
            InjectionPlan::new(config),
            Err(SecretError::Loop { .. })
        ));
    }

    #[test]
    fn test_size_parsing() {
        assert_eq!(MemSize::from_str("100").unwrap().bytes, 100);
        assert_eq!(MemSize::from_str("1k").unwrap().bytes, 1024);
        assert_eq!(MemSize::from_str("10M").unwrap().bytes, 10 * 1024 * 1024);
    }
}
