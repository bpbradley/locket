//! Secret file registry
//!
//! This module defines the `SecretFileRegistry`, which maintains
//! a mapping of secret source files to their intended output destinations
//! based on configured path mappings and `SecretFile` definitions.
use crate::path::{AbsolutePath, CanonicalPath, ConfinedPath};
use crate::secrets::file::{FileSource, SecretFile};
use crate::secrets::{MemSize, SecretError};
use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::path::PathBuf;
use tracing::{debug, warn};
use walkdir::WalkDir;

/// A mapping of a source directory or file to a destination path.
///
/// Constructed when directory-source bindings are lowered; it is not a
/// configuration surface. The `CanonicalPath` source carries the
/// must-exist-on-disk guarantee.
#[derive(Debug, Clone)]
pub struct PathMapping {
    src: CanonicalPath,
    dst: ConfinedPath,
}

impl PathMapping {
    pub fn new(src: CanonicalPath, dst: ConfinedPath) -> Self {
        Self { src, dst }
    }
    pub fn src(&self) -> &CanonicalPath {
        &self.src
    }
    pub fn dst(&self) -> &AbsolutePath {
        self.dst.path()
    }
}

#[derive(Debug, Clone)]
enum RegistryKind {
    /// File belongs to a directory mapping
    Mapped { mapping_idx: usize },
    /// File was explicitly pinned via configuration
    Pinned,
}

/// A file that is no longer tracked.
#[derive(Debug)]
pub struct Removed {
    pub file: SecretFile,
    /// The directory that outlives the file's output: the destination of
    /// the binding that produced it.
    pub keep: AbsolutePath,
}

#[derive(Debug, Clone)]
struct RegistryEntry {
    file: SecretFile,
    kind: RegistryKind,
}

/// Registry of secret files, tracking their source paths and intended destinations.
///
/// It supports operations to upsert files based on mappings and to remove
/// files or directories.
///
/// The registry ensures that pinned files are respected
/// and that mapping precedence is correctly handled to avoid collisions.
#[derive(Debug, Default)]
pub struct SecretFileRegistry {
    mappings: Vec<PathMapping>,
    pinned: HashMap<AbsolutePath, SecretFile>,
    files: BTreeMap<AbsolutePath, RegistryEntry>,
    max_file_size: MemSize,
}

impl SecretFileRegistry {
    pub fn new(
        mappings: Vec<PathMapping>,
        secrets: Vec<SecretFile>,
        max_file_size: MemSize,
    ) -> Self {
        let mut pinned = HashMap::new();

        for s in secrets {
            if let FileSource::Disk(p) = s.source() {
                // TODO: Source should ideally carry the logical AbsolutePath
                // to support pinning symlinks correctly. For now, we use the
                // canonical path as the key.
                pinned.insert(AbsolutePath::from(p.clone()), s);
            }
        }
        let mut registry = Self {
            mappings,
            pinned,
            files: BTreeMap::new(),
            max_file_size,
        };

        registry.scan();

        registry
    }

    fn scan(&mut self) {
        let roots: Vec<PathBuf> = self
            .mappings
            .iter()
            .map(|m| m.src().to_path_buf())
            .collect();

        for src in roots {
            for entry in WalkDir::new(&src)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file())
            {
                if let Err(e) = self.upsert(entry.path().into()) {
                    warn!("Failed to scan mapped file {:?}: {}", entry.path(), e);
                }
            }
        }

        let pinned: Vec<AbsolutePath> = self.pinned.keys().cloned().collect();
        for path in pinned {
            if path.exists()
                && let Err(e) = self.upsert(path.clone())
            {
                warn!("Failed to scan pinned file {:?}: {}", path, e);
            }
        }
    }

    /// Helper to find the best (longest prefix) mapping for a given path.
    fn find_mapping(&self, path: &AbsolutePath) -> Option<(usize, &PathMapping)> {
        self.mappings
            .iter()
            .enumerate()
            .filter(|(_, m)| path.starts_with(m.src()))
            .max_by_key(|(_, m)| m.src().as_os_str().len())
    }

    pub fn upsert(&mut self, src: AbsolutePath) -> Result<Option<SecretFile>, SecretError> {
        // Check Pinned Config first
        // If the file matches a pinned configuration, enforce that config.
        if let Some((key, pinned)) = self.pinned.get_key_value(&src) {
            let entry = RegistryEntry {
                file: pinned.clone(),
                kind: RegistryKind::Pinned,
            };
            self.files.insert(key.clone(), entry);
            debug!("Tracked pinned file: {:?}", src);
            return Ok(Some(pinned.clone()));
        }

        // Check existing
        if let Some(entry) = self.files.get(&src) {
            return Ok(Some(entry.file.clone()));
        }

        if let Some((idx, mapping)) = self.find_mapping(&src) {
            let rel = src
                .strip_prefix(mapping.src())
                .map_err(|_| SecretError::Parse("path strip failed".into()))?;
            let dest = mapping
                .dst
                .join(rel)
                .ok_or_else(|| SecretError::Parse("path strip failed".into()))?;

            let src_canon = match src.canonicalize() {
                Ok(p) => p,
                Err(SecretError::SourceMissing(_)) => {
                    debug!("File Missing: {:?}. Ignoring.", src);
                    return Ok(None);
                }
                Err(e) => return Err(e),
            };

            let file = SecretFile::from_file(src_canon.clone(), dest, self.max_file_size);

            let entry = RegistryEntry {
                file: file.clone(),
                kind: RegistryKind::Mapped { mapping_idx: idx },
            };
            self.files.insert(src.clone(), entry);
            debug!("Tracked mapped file: {:?}", src);
            return Ok(Some(file));
        }

        Ok(None)
    }

    /// Stops tracking `src` and everything beneath it.
    pub fn remove(&mut self, src: &AbsolutePath) -> Vec<Removed> {
        let removed_keys: Vec<AbsolutePath> = self
            .files
            .range::<AbsolutePath, _>((Bound::Included(src), Bound::Unbounded))
            .take_while(|(k, _)| k.starts_with(src))
            .map(|(k, _)| k.clone())
            .collect();

        let mut results = Vec::with_capacity(removed_keys.len());
        for key in removed_keys {
            if let Some(entry) = self.files.remove(&key) {
                debug!("Removed secret file: {:?}", key);
                let keep = match entry.kind {
                    RegistryKind::Mapped { mapping_idx } => {
                        self.mappings[mapping_idx].dst().clone()
                    }
                    RegistryKind::Pinned => entry
                        .file
                        .dest()
                        .parent()
                        .unwrap_or_else(|| entry.file.dest().clone()),
                };
                results.push(Removed {
                    file: entry.file,
                    keep,
                });
            }
        }
        results
    }

    pub fn iter(&self) -> impl Iterator<Item = &SecretFile> {
        self.files.values().map(|e| &e.file)
    }

    pub fn mappings(&self) -> &[PathMapping] {
        &self.mappings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};
    use tempfile::tempdir;

    fn make_mapping(src: impl AsRef<Path>, dst: impl AsRef<Path>) -> PathMapping {
        PathMapping::new(
            CanonicalPath::try_new(src).expect("test source must exist"),
            ConfinedPath::root_dir(AbsolutePath::new(dst)),
        )
    }

    #[test]
    fn test_mapping_priority() {
        // Setup FS
        let tmp = tempdir().unwrap();
        let root = tmp.path();

        let src_root = root.join("templates");
        let src_secure = src_root.join("secure");
        let src_nested = src_secure.join("nested");

        fs::create_dir_all(&src_nested).unwrap();

        // Create files on disk so canonicalization succeeds
        let f_common = AbsolutePath::new(src_root.join("common.yaml"));
        let f_db = AbsolutePath::new(src_secure.join("db.yaml"));
        let f_key = AbsolutePath::new(src_nested.join("key"));

        fs::write(&f_common, "data").unwrap();
        fs::write(&f_db, "data").unwrap();
        fs::write(&f_key, "data").unwrap();

        // Setup Logic
        let mut fs = SecretFileRegistry {
            mappings: vec![
                make_mapping(&src_root, "/secrets/general"),
                make_mapping(&src_secure, "/secrets/specific"),
            ],
            ..Default::default()
        };

        // General file
        let general = fs
            .upsert(f_common.clone())
            .expect("io error")
            .expect("should be tracked");
        assert_eq!(
            general.dest().to_path_buf(),
            PathBuf::from("/secrets/general/common.yaml")
        );

        // Specific file
        let specific = fs
            .upsert(f_db.clone())
            .expect("io error")
            .expect("should be tracked");
        assert_eq!(
            specific.dest().to_path_buf(),
            PathBuf::from("/secrets/specific/db.yaml")
        );

        // Specific nested
        let specific_nested = fs
            .upsert(f_key.clone())
            .expect("io error")
            .expect("should be tracked");
        assert_eq!(
            specific_nested.dest().to_path_buf(),
            PathBuf::from("/secrets/specific/nested/key")
        );
    }

    #[test]
    fn test_prefix_collision() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let src_root = root.join("app");

        let dir_a = AbsolutePath::new(src_root.join("DIRA"));
        let dir_aa = src_root.join("DIRAA");

        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_aa).unwrap();

        let f_a = AbsolutePath::new(dir_a.join("file.txt"));
        let f_aa = AbsolutePath::new(dir_aa.join("file.txt"));

        fs::write(&f_a, "").unwrap();
        fs::write(&f_aa, "").unwrap();

        let mut fs = SecretFileRegistry::default();
        fs.mappings.push(make_mapping(&src_root, "/out"));

        fs.upsert(f_a.clone()).unwrap();
        fs.upsert(f_aa.clone()).unwrap();

        assert_eq!(fs.files.len(), 2);

        // Remove DIRA. Should not remove DIRAA.
        let removed = fs.remove(&dir_a);

        assert_eq!(removed.len(), 1);

        // Check that the removed file is indeed f_a
        // We check the source because SecretFile stores canonical paths
        if let FileSource::Disk(p) = removed[0].file.source() {
            assert_eq!(p, &f_a.canonicalize().unwrap());
        }

        // Verify DIRAA is still there
        assert!(fs.files.contains_key(&f_aa));
    }

    #[test]
    fn test_recursive_removal() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();
        let src = root.join("root");

        let sub = AbsolutePath::new(src.join("sub"));
        let nested = sub.join("nested");
        fs::create_dir_all(&nested).unwrap();

        let f_a = AbsolutePath::new(src.join("a.txt"));
        let f_b = AbsolutePath::new(sub.join("b.txt"));
        let f_c = AbsolutePath::new(nested.join("c.txt"));
        let f_z = AbsolutePath::new(src.join("z.txt"));

        for p in [&f_a, &f_b, &f_c, &f_z] {
            fs::write(p, "").unwrap();
        }

        let mut fs = SecretFileRegistry::default();
        fs.mappings.push(make_mapping(&src, "/out"));

        fs.upsert(f_a.clone()).unwrap();
        fs.upsert(f_b.clone()).unwrap();
        fs.upsert(f_c.clone()).unwrap();
        fs.upsert(f_z.clone()).unwrap();

        assert_eq!(fs.files.len(), 4);

        let removed = fs.remove(&sub);

        assert_eq!(removed.len(), 2);

        // Verify state
        assert!(fs.files.contains_key(&f_a));
        assert!(fs.files.contains_key(&f_z));
        assert!(!fs.files.contains_key(&f_b));
        assert!(!fs.files.contains_key(&f_c));
    }

    #[test]
    fn test_ignore_unmapped() {
        let tmp = tempdir().unwrap();
        let root = tmp.path();

        let src = root.join("templates");
        fs::create_dir_all(&src).unwrap();

        let mut fs = SecretFileRegistry::default();
        fs.mappings.push(make_mapping(&src, "/secrets"));

        // File totally outside
        let outside = AbsolutePath::new(root.join("passwd"));
        fs::write(&outside, "").unwrap();

        let res = fs.upsert(outside).unwrap();
        assert!(res.is_none());

        // Unmapped prefix
        let backup = root.join("templates_backup");
        fs::create_dir_all(&backup).unwrap();
        let backup_file = AbsolutePath::new(backup.join("file"));
        fs::write(&backup_file, "").unwrap();

        let res = fs.upsert(backup_file).unwrap();
        assert!(res.is_none());
    }
}
