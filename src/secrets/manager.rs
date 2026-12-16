//! Secret file management.
//!
//! This module defines the `SecretFileManager`, which is responsible for
//! managing secret files based on file-backed templates containing secret references.

use crate::binding::{Binding, DestKind, FileSecret, Source};
use crate::events::{EventHandler, FsEvent, HandlerError};
use crate::path::{AbsolutePath, CanonicalPath};
use crate::provider::SecretsProvider;
use crate::secrets::config::{InjectFailurePolicy, SecretManagerConfig};
use crate::secrets::registry::{PathMapping, SecretFileRegistry};
use crate::secrets::{MemSize, SecretError, file::SecretFile};
use crate::template::Template;
use async_trait::async_trait;
use secrecy::ExposeSecret;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{debug, info, warn};

/// What the configured bindings materialize to at runtime.
///
/// Bindings lower into three classes: inline sources become literal files,
/// disk file sources become pinned files,
/// and disk directory sources become registry mappings.
///
/// Construction validates the result, so an invalid lowering cannot exist.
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
        let plan = Self::lower(secrets, out, max_file_size)?;
        plan.validate_distinct_sources()?;
        plan.validate_structure(out)?;
        Ok(plan)
    }

    fn lower(
        secrets: &[FileSecret],
        out: &AbsolutePath,
        max_file_size: MemSize,
    ) -> Result<Self, SecretError> {
        let mut plan = Self {
            literals: Vec::new(),
            pinned: Vec::new(),
            mappings: Vec::new(),
        };

        for secret in secrets {
            match secret.binding() {
                Binding::Bound { dst, src } => match src {
                    Source::Inline(template) => {
                        plan.literals
                            .push(SecretFile::literal(template.clone(), dst.resolve(out)));
                    }
                    Source::Disk(path) if path.is_dir() => {
                        plan.mappings
                            .push(PathMapping::new(path.clone(), dst.resolve(out)));
                    }
                    Source::Disk(path) => {
                        let dest = match dst.kind() {
                            DestKind::File => dst.resolve(out),
                            DestKind::Dir => dst.resolve(out).join(derive_filename(path)?),
                        };
                        plan.pinned
                            .push(SecretFile::from_file(path.clone(), dest, max_file_size));
                    }
                },
                Binding::Anonymous(path) => {
                    if path.is_dir() {
                        plan.mappings
                            .push(PathMapping::new(path.clone(), out.clone()));
                    } else {
                        let dest = out.join(derive_filename(path)?);
                        plan.pinned
                            .push(SecretFile::from_file(path.clone(), dest, max_file_size));
                    }
                }
            }
        }

        Ok(plan)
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

    /// Rejects feedback loops (an output directory inside a watched source)
    /// and self-destruct scenarios (a source inside an output directory).
    fn validate_structure(&self, out: &AbsolutePath) -> Result<(), SecretError> {
        let mut destinations: Vec<&AbsolutePath> = Vec::new();
        for m in &self.mappings {
            destinations.push(m.dst());
        }
        for f in self.pinned.iter().chain(self.literals.iter()) {
            destinations.push(f.dest());
        }
        destinations.push(out);

        for m in &self.mappings {
            let src = m.src();
            for dst in &destinations {
                if dst.starts_with(src) {
                    return Err(SecretError::Loop {
                        src: src.to_path_buf(),
                        dst: dst.to_path_buf(),
                    });
                }
                if src.starts_with(dst) {
                    return Err(SecretError::Destructive {
                        src: src.to_path_buf(),
                        dst: dst.to_path_buf(),
                    });
                }
            }
        }
        Ok(())
    }
}

fn derive_filename(path: &CanonicalPath) -> Result<&str, SecretError> {
    path.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
        SecretError::Parse(format!(
            "Could not derive a valid filename from path: {:?}",
            path
        ))
    })
}

/// Building a plan reads the configured sources but needs no provider and
/// writes nothing, so a configuration can be checked before any resource
/// is acquired on its behalf.
pub struct InjectionPlan {
    config: SecretManagerConfig,
    registry: SecretFileRegistry,
    literals: Vec<SecretFile>,
}

impl InjectionPlan {
    pub fn new(config: SecretManagerConfig) -> Result<Self, SecretError> {
        let lowered = LoweredBindings::new(&config.secrets, &config.out, config.max_file_size)?;
        let registry =
            SecretFileRegistry::new(lowered.mappings, lowered.pinned, config.max_file_size);

        let plan = Self {
            config,
            registry,
            literals: lowered.literals,
        };
        plan.collisions()?;
        Ok(plan)
    }

    fn iter_secrets(&self) -> impl Iterator<Item = &SecretFile> {
        self.registry.iter().chain(self.literals.iter())
    }

    fn collisions(&self) -> Result<(), SecretError> {
        // Collect all secret destinations and label their sources
        let mut entries: Vec<(&AbsolutePath, String)> = Vec::new();

        for file in self.iter_secrets() {
            entries.push((file.dest(), format!("File({})", file.source().label())));
        }

        // Sort Lexicographically
        entries.sort_by_key(|(path, _)| *path);

        // Linear scan
        for i in 0..entries.len().saturating_sub(1) {
            let (curr_path, curr_src) = &entries[i];
            let (next_path, next_src) = &entries[i + 1];

            // Collision
            if curr_path == next_path {
                return Err(SecretError::Collision {
                    first: curr_src.clone(),
                    second: next_src.clone(),
                    dst: curr_path.to_path_buf(),
                });
            }

            // Nesting conflict
            if next_path.starts_with(curr_path) {
                return Err(SecretError::StructureConflict {
                    blocker: curr_src.clone(),
                    blocked: next_src.clone(),
                });
            }
        }

        Ok(())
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

    async fn resolve(&self, file: &SecretFile) -> Result<String, SecretError> {
        let f = file.clone();
        let content =
            tokio::task::spawn_blocking(move || f.content().map(|c| c.into_owned())).await??;

        let tpl = Template::parse(&content, &*self.provider);

        if tpl.has_secrets() {
            let references_to_fetch = tpl.references();

            info!(dst=?file.dest(), count=references_to_fetch.len(), "fetching secrets from template");
            let secrets_map = self.provider.fetch_map(&references_to_fetch).await?;

            let output = tpl.render_with(|k| secrets_map.get(k).map(|s| s.expose_secret()));
            Ok(output.into_owned())
        } else {
            // Try to parse the entire trimmed content as a single reference.
            if let Some(reference) = self.provider.parse(content.trim()) {
                info!(dst=?file.dest(), "fetching bare secret");

                let secrets_map = self
                    .provider
                    .fetch_map(std::slice::from_ref(&reference))
                    .await?;

                match secrets_map.get(&reference) {
                    Some(val) => Ok(val.expose_secret().to_string()),
                    None => {
                        warn!(dst=?file.dest(), "provider returned success but secret value was missing");
                        Ok(content) // Fallback to original content
                    }
                }
            } else {
                // Not a template and not a bare secret, so just return the original content.
                debug!(dst=?file.dest(), "no resolvable secrets found; passing through");
                Ok(content)
            }
        }
    }

    pub async fn materialize(&self, file: &SecretFile, content: String) -> Result<(), SecretError> {
        let writer = self.config.writer.clone();
        let dest = file.dest().clone();
        let bytes = content.into_bytes();

        tokio::task::spawn_blocking(move || writer.atomic_write(&dest, &bytes)).await??;

        Ok(())
    }

    async fn handle_policy(
        &self,
        file: &SecretFile,
        err: SecretError,
        policy: InjectFailurePolicy,
    ) -> Result<(), SecretError> {
        if let SecretError::SourceMissing(path) = &err {
            debug!("Source doesn't exist: {:?}. Ignoring.", path);
            return Ok(());
        }

        match policy {
            InjectFailurePolicy::Error => Err(err),
            InjectFailurePolicy::Passthrough => {
                warn!(
                    src = ?file.source().label(),
                    dst = ?file.dest(),
                    error = ?err,
                    "injection failed; policy=passthrough. Reverting to raw copy."
                );
                let f = file.clone();
                let raw = tokio::task::spawn_blocking(move || {
                    // unwrap_or_default to take IO errors during fallback
                    // if we can't read the source, we just don't write anything
                    f.content().map(|c| c.into_owned()).unwrap_or_default()
                })
                .await?;

                if !raw.is_empty() {
                    self.materialize(file, raw).await?;
                }
                Ok(())
            }
            InjectFailurePolicy::Ignore => {
                warn!(src = ?file.source().label(), dst = ?file.dest(), error = ?err, "injection failed; ignoring");
                Ok(())
            }
        }
    }

    pub async fn process(&self, file: &SecretFile) -> Result<(), SecretError> {
        match self.resolve(file).await {
            Ok(content) => {
                if let Err(e) = self.materialize(file, content).await {
                    return self
                        .handle_policy(file, e, self.config.inject_failure_policy)
                        .await;
                }
                Ok(())
            }
            Err(e) => {
                self.handle_policy(file, e, self.config.inject_failure_policy)
                    .await
            }
        }
    }

    pub async fn inject_all(&self) -> Result<(), SecretError> {
        for file in self.iter_secrets() {
            self.process(file).await?;
        }
        Ok(())
    }

    fn handle_remove(&mut self, src: AbsolutePath) -> Result<(), SecretError> {
        let removed = self.registry.remove(&src);
        if removed.is_empty() {
            debug!(
                ?src,
                "event: path removed but no secrets were tracked there"
            );
            return Ok(());
        }

        for file in &removed {
            let dst = file.dest();
            if dst.exists() {
                std::fs::remove_file(dst)?;
            }
            debug!("event: removed secret file: {:?}", file.dest());
        }

        // Clean up empty parent directories
        if let Some(ceiling) = self.registry.resolve(src.clone()) {
            self.cleanup_parents(removed, &ceiling);
        }

        Ok(())
    }

    fn cleanup_parents(&self, removed_files: Vec<SecretFile>, ceiling: &AbsolutePath) {
        let mut candidates = std::collections::HashSet::new();
        for file in removed_files {
            if let Some(parent) = file.dest().parent() {
                candidates.insert(parent.to_path_buf());
            }
        }

        for dir in candidates {
            if let Ok(candidate) = CanonicalPath::try_new(dir)
                && candidate.starts_with(ceiling)
            {
                self.bubble_delete(candidate.into(), ceiling);
            }
        }
    }

    fn bubble_delete(&self, start_dir: AbsolutePath, ceiling: &AbsolutePath) {
        let mut current = start_dir;
        loop {
            if !current.starts_with(ceiling) {
                break;
            }
            // Attempt removal; stop if not empty or other error
            match std::fs::remove_dir(&current) {
                Ok(_) => {
                    if current == *ceiling {
                        break;
                    }
                    match current.parent() {
                        Some(p) => current = p,
                        None => break,
                    }
                }
                Err(_) => break,
            }
        }
    }

    async fn handle_move(
        &mut self,
        old: AbsolutePath,
        new: CanonicalPath,
    ) -> Result<(), SecretError> {
        if let Some((from_dst, to_dst)) = self.registry.try_rebase(&old, &new.clone().into()) {
            debug!(?from_dst, ?to_dst, "attempting optimistic rename");

            if let Some(p) = to_dst.parent() {
                tokio::fs::create_dir_all(p).await?;
            }

            match tokio::fs::rename(&from_dst, &to_dst).await {
                Ok(_) => {
                    debug!(?old, ?new, "moved");
                    // Cleanup old parent dirs
                    if let Some(parent) = from_dst.parent()
                        && let Some(ceiling) = self.registry.resolve(old.clone())
                        && let Some(ceil_parent) = ceiling.parent()
                    {
                        self.bubble_delete(parent, &ceil_parent);
                    }
                    return Ok(());
                }
                Err(e) => {
                    warn!(error=?e, "move failed; falling back to reinjection");
                    // rollback registry state
                    self.registry.remove(&new.clone().into());
                    if from_dst.exists() {
                        let _ = tokio::fs::remove_file(&from_dst).await;
                    }
                }
            }
        }

        // Fallback
        debug!(?old, ?new, "fallback move via remove + write");
        self.handle_remove(old)?;
        self.handle_write(new).await?;

        Ok(())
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

        match self.registry.upsert(src.into())? {
            Some(file) => {
                self.process(&file).await?;
            }
            None => {
                // File ignored
            }
        }
        Ok(())
    }
}

/// File system watch handler for SecretFileManager.
///
/// It responds to file system events by updating or removing
/// the corresponding secret files as needed. Its purpose is to
/// reflect changes in template source files to the managed secret files.
#[async_trait]
impl EventHandler for SecretFileManager {
    fn paths(&self) -> Vec<AbsolutePath> {
        self.sources()
    }

    async fn handle(&mut self, events: Vec<FsEvent>) -> Result<(), HandlerError> {
        for event in events {
            let result = match event {
                FsEvent::Write(src) => match src.canonicalize() {
                    Ok(canon) => self.handle_write(canon).await,
                    Err(e) => {
                        debug!(?src, "write/create event for missing file; ignoring: {}", e);
                        Ok(())
                    }
                },
                FsEvent::Remove(src) => self.handle_remove(src),

                FsEvent::Move { from, to } => {
                    match to.canonicalize() {
                        Ok(new_canon) => self.handle_move(from, new_canon).await,
                        Err(e) => {
                            // Moved to path is missing. Treat as a delete of old file.
                            debug!(
                                ?to,
                                "move destination missing; downgrading to remove: {}", e
                            );
                            self.handle_remove(from)
                        }
                    }
                }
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

        let out = AbsolutePath::new("/out");
        let inside = format!("{}/generated={{{{ bao://x }}}}", dir.display());
        let secrets: Vec<FileSecret> = [format!("mapped/=@{}/", dir.display()), inside]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();

        assert!(matches!(
            LoweredBindings::new(&secrets, &out, MemSize::default()),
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
