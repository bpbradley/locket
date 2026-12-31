//! Utilities for writing files atomically with explicit permissions.
//!
//! This module provides the `FileWriter` struct, which can write data to files
//! using temporary files and atomic renames to ensure that consumers never
//! see partially written files. It also ensures that the destination directories
//! exist with the correct permissions before writing.
use crate::path::ConfinedFile;
use clap::Args;
use locket_derive::LayeredConfig;
use nix::unistd::{Gid, Uid};
use secrecy::zeroize::Zeroizing;
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata};
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use thiserror::Error;

mod dir;
use dir::Dir;

#[derive(Debug, Error)]
pub enum WriterError {
    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Mode(#[from] FsModeError),

    #[error(
        "{link:?} is a symbolic link inside the output root {root:?}; links are not followed there"
    )]
    Unconfined { link: PathBuf, root: PathBuf },
}

/// The name of a [`ConfinedFile`] in the open directory that holds it,
/// reached from the root without following a link.
struct Entry<'a> {
    target: &'a ConfinedFile,
    dir: Dir,
    name: &'a OsStr,
    /// The handle of each directory's parent, from the root down, with the
    /// directory's name.
    descent: Vec<(Dir, &'a OsStr)>,
}

impl<'a> Entry<'a> {
    /// `None` when the root or a directory on the way does not exist.
    fn existing(target: &'a ConfinedFile) -> Result<Option<Self>, WriterError> {
        match Self::descend(target, Dir::open, Dir::child) {
            Ok(entry) => Ok(Some(entry)),
            Err(WriterError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn descend(
        target: &'a ConfinedFile,
        root: impl FnOnce(&Path) -> io::Result<Dir>,
        enter: impl Fn(&Dir, &OsStr) -> io::Result<Dir>,
    ) -> Result<Self, WriterError> {
        let relative = target.relative();
        let mut dir = root(target.root())?;
        let mut descent = Vec::new();
        let mut reached = target.root().to_path_buf();

        for directory in relative.as_path().parent().into_iter().flat_map(Path::iter) {
            reached.push(directory);
            let child = match enter(&dir, directory) {
                Ok(child) => child,
                Err(_) if dir.is_link(directory) => {
                    return Err(WriterError::Unconfined {
                        link: reached,
                        root: target.root().to_path_buf(),
                    });
                }
                Err(e) => return Err(e.into()),
            };
            descent.push((std::mem::replace(&mut dir, child), directory));
        }

        Ok(Self {
            target,
            dir,
            name: relative.file_name(),
            descent,
        })
    }

    fn remove(self, keep: &Path) -> Result<(), WriterError> {
        match self.dir.remove_file(self.name) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }

        let prunable = Path::parent(&self.target.path())
            .and_then(|holder| holder.strip_prefix(keep).ok())
            .map_or(0, |between| between.iter().count());
        for (holder, directory) in self.descent.iter().rev().take(prunable) {
            if holder.remove_dir(directory).is_err() {
                break;
            }
        }

        Ok(())
    }
}

/// Removes the file at `target`, then the directories that leaves empty,
/// deepest first. Pruning stops below `keep`. Neither `keep` nor the root
/// is ever removed, and a directory that still holds anything stays.
pub fn remove(target: &ConfinedFile, keep: &Path) -> Result<(), WriterError> {
    match Entry::existing(target)? {
        Some(entry) => entry.remove(keep),
        None => Ok(()),
    }
}

/// What is already at the name an output is written to.
struct Existing {
    file: File,
    metadata: Metadata,
}

impl Existing {
    fn open(entry: &Entry<'_>) -> io::Result<Self> {
        let file = entry.dir.file(entry.name)?;
        let metadata = file.metadata()?;
        Ok(Self { file, metadata })
    }

    fn is_file_with(&self, mode: FsMode, owner: FsOwner) -> bool {
        self.metadata.is_file()
            && self.metadata.mode() & 0o7777 == u32::from(mode)
            && (self.metadata.uid(), self.metadata.gid()) == (owner.uid, owner.gid)
    }

    /// What is read is a secret and is wiped.
    fn holds(mut self, mut bytes: &[u8]) -> io::Result<bool> {
        if self.metadata.len() != bytes.len() as u64 {
            return Ok(false);
        }
        let mut read = Zeroizing::new([0u8; 8192]);
        loop {
            let count = self.file.read(&mut read[..])?;
            if count == 0 {
                return Ok(bytes.is_empty());
            }
            match bytes.split_at_checked(count) {
                Some((expected, rest)) if read[..count] == *expected => bytes = rest,
                _ => return Ok(false),
            }
        }
    }
}

/// A file written beside its final name. Removed again unless published.
struct Temporary<'a> {
    dir: &'a Dir,
    name: Option<OsString>,
    file: File,
}

impl<'a> Temporary<'a> {
    fn create(dir: &'a Dir, permissions: FsMode) -> io::Result<Self> {
        let (file, name) = dir.create_temporary(permissions)?;
        Ok(Self {
            dir,
            name: Some(name),
            file,
        })
    }

    fn publish(mut self, name: &OsStr) -> io::Result<()> {
        if let Some(temporary) = &self.name {
            self.dir.rename(temporary, name)?;
            self.name = None;
        }
        Ok(())
    }
}

impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        if let Some(name) = &self.name {
            let _ = self.dir.remove_file(name);
        }
    }
}

/// Specific errors related to FsMode parsing and validation.
#[derive(Debug, Error)]
pub enum FsModeError {
    #[error("invalid octal format '{input}': {source}")]
    InvalidOctal {
        input: String,
        #[source]
        source: std::num::ParseIntError,
    },

    #[error("symbolic permission must be 9 chars (e.g. 'rwxr-xr-x'), got '{0}'")]
    InvalidSymbolicLen(String),

    #[error("invalid symbolic character '{char}' at position {pos}")]
    InvalidSymbolicChar { char: char, pos: usize },

    #[error("permission mode 0o{0:o} exceeds limit 0o7777")]
    ValueTooLarge(u32),

    #[error("invalid owner format '{0}', expected 'uid:gid'")]
    InvalidOwner(String),

    #[error("invalid uid '{input}': {source}")]
    InvalidUid {
        input: String,
        source: std::num::ParseIntError,
    },

    #[error("invalid gid '{input}': {source}")]
    InvalidGid {
        input: String,
        source: std::num::ParseIntError,
    },
}

/// Utilities for writing files atomically with explicit permissions.
#[derive(Clone, Args, Serialize, Deserialize, LayeredConfig, Debug, Default)]
#[serde(rename_all = "kebab-case")]
#[locket(try_into = "FileWriter")]
pub struct FileWriterArgs {
    /// File permission mode
    #[clap(long, env = "LOCKET_FILE_MODE")]
    #[locket(default = FsMode::new(0o600))]
    file_mode: Option<FsMode>,
    /// Directory permission mode
    #[clap(long, env = "LOCKET_DIR_MODE")]
    #[locket(default = FsMode::new(0o700))]
    dir_mode: Option<FsMode>,

    /// Owner of the file/dir
    ///
    /// Defaults to the running user/group.
    /// The running user must have write permissions on the directory to change the owner.
    #[clap(long, env = "LOCKET_FILE_OWNER")]
    #[locket(optional)]
    user: Option<FsOwner>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct FileWriter {
    file_mode: FsMode,
    dir_mode: FsMode,
    user: Option<FsOwner>,
}

impl FileWriter {
    pub fn new(file_mode: FsMode, dir_mode: FsMode) -> Self {
        Self {
            file_mode,
            dir_mode,
            user: None,
        }
    }

    pub fn with_user(mut self, user: FsOwner) -> Self {
        self.user = Some(user);
        self
    }

    pub fn get_user(&self) -> Option<&FsOwner> {
        self.user.as_ref()
    }

    /// Writes data to a temporary file and atomically swaps it into place.
    ///
    /// This ensures that consumers never see a partially written file.
    /// Directories that are missing are created with the configured mode
    /// and owner. Directories that exist are left as they are.
    ///
    /// A file that is already what this write would leave is not written
    /// again, so whoever watches it is told of a change only when there
    /// is one.
    pub fn atomic_write(&self, output: &ConfinedFile, bytes: &[u8]) -> Result<(), WriterError> {
        let entry = self.entry(output)?;
        if self.is_up_to_date(&entry, bytes) {
            return Ok(());
        }

        let mut temporary = Temporary::create(&entry.dir, self.file_mode)?;
        temporary.file.write_all(bytes)?;
        self.own(&temporary.file)?;
        temporary.file.sync_all()?;
        temporary.publish(entry.name)?;

        // The file is in place, so a failed sync must not report a failed
        // write.
        if let Err(error) = entry.dir.sync() {
            tracing::warn!(dst = ?output.path(), %error, "could not sync the directory of a written file");
        }
        Ok(())
    }

    /// Whether `entry` is already the file this write would leave. One
    /// that cannot be read is not.
    fn is_up_to_date(&self, entry: &Entry<'_>, bytes: &[u8]) -> bool {
        Existing::open(entry)
            .and_then(|existing| {
                let owner = self.owner_of_new_files(&entry.dir)?;
                Ok(existing.is_file_with(self.file_mode, owner) && existing.holds(bytes)?)
            })
            .unwrap_or(false)
    }

    /// The owner a file written into `dir` now would get: the configured
    /// one, or whoever runs this.
    fn owner_of_new_files(&self, dir: &Dir) -> io::Result<FsOwner> {
        match self.user {
            Some(user) => Ok(user),
            None => Ok(FsOwner::new(
                Uid::effective().as_raw(),
                dir.group_of_new_files()?.as_raw(),
            )),
        }
    }

    /// The entry for `target`, creating the root and every directory on the
    /// way that is missing.
    fn entry<'a>(&self, target: &'a ConfinedFile) -> Result<Entry<'a>, WriterError> {
        Entry::descend(
            target,
            |root| self.root(root),
            |dir, name| self.enter(dir, name),
        )
    }

    /// Opens `root`, creating it and any ancestors that are missing.
    fn root(&self, root: &Path) -> io::Result<Dir> {
        match Dir::open(root) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let (Some(parent), Some(name)) = (root.parent(), root.file_name()) else {
                    return Err(e);
                };
                self.enter(&self.root(parent)?, name)
            }
            result => result,
        }
    }

    /// Only a directory created here takes the configured mode and owner.
    fn enter(&self, dir: &Dir, name: &OsStr) -> io::Result<Dir> {
        match dir.create_child(name, self.dir_mode) {
            Ok(child) => {
                self.own(&child)?;
                Ok(child)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => dir.child(name),
            Err(e) => Err(e),
        }
    }

    fn own(&self, fd: impl AsFd) -> io::Result<()> {
        if let Some(user) = self.user {
            let (uid, gid) = user.as_nix();
            nix::unistd::fchown(fd, Some(uid), Some(gid))?;
        }
        Ok(())
    }
}

impl Default for FileWriter {
    fn default() -> Self {
        Self {
            file_mode: FsMode::new(0o600),
            dir_mode: FsMode::new(0o700),
            user: None,
        }
    }
}

impl std::fmt::Debug for FileWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileWriter")
            .field("file_mode", &format_args!("0o{:?}", self.file_mode))
            .field("dir_mode", &format_args!("0o{:?}", self.dir_mode))
            .field("owner", &self.user)
            .finish()
    }
}

/// Wrapper for filesystem permission bits (e.g., 0o600).
///
/// This ensures that permission values are validated (must be <= 0o7777)
/// and correctly interpreted as octal.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[serde(try_from = "String")]
pub struct FsMode(u32);

impl TryFrom<String> for FsMode {
    type Error = FsModeError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl FsMode {
    /// Creates a new `FsMode` from a `u32` bitmask.
    ///
    /// # Panics
    /// Panics if `mode` > 0o7777 (invalid permission bits).
    /// This check happens at compile-time if used in a `const` or `static`.
    pub const fn new(mode: u32) -> Self {
        if mode > 0o7777 {
            // Static string panic is supported in const fn
            panic!("FsMode: value exceeds 0o7777");
        }
        Self(mode)
    }

    /// Tries to create a new `FsMode`, returning an error if invalid.
    pub fn try_new(mode: u32) -> Result<Self, FsModeError> {
        if mode > 0o7777 {
            return Err(FsModeError::ValueTooLarge(mode));
        }
        Ok(Self(mode))
    }

    fn from_symbolic(s: &str) -> Result<Self, FsModeError> {
        if s.len() != 9 {
            return Err(FsModeError::InvalidSymbolicLen(s.to_string()));
        }

        let mut mode = 0u32;
        let chars: Vec<char> = s.chars().collect();

        // Iterate over user (0), group (1), other (2)
        for (i, chunk) in chars.chunks(3).enumerate() {
            let mut bits = 0;

            let check =
                |c: char, target: char, val: u32, offset: usize| -> Result<u32, FsModeError> {
                    match c {
                        x if x == target => Ok(val),
                        '-' => Ok(0),
                        x => Err(FsModeError::InvalidSymbolicChar {
                            char: x,
                            pos: offset,
                        }),
                    }
                };

            bits |= check(chunk[0], 'r', 4, i * 3)?;
            bits |= check(chunk[1], 'w', 2, i * 3 + 1)?;
            bits |= check(chunk[2], 'x', 1, i * 3 + 2)?;

            // Shift: User(6), Group(3), Other(0)
            mode |= bits << ((2 - i) * 3);
        }

        Ok(Self(mode))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[serde(try_from = "String")]
pub struct FsOwner {
    pub uid: u32,
    pub gid: u32,
}

impl FsOwner {
    pub fn new(uid: u32, gid: u32) -> Self {
        Self { uid, gid }
    }

    pub fn as_nix(&self) -> (Uid, Gid) {
        (Uid::from_raw(self.uid), Gid::from_raw(self.gid))
    }
}

impl TryFrom<String> for FsOwner {
    type Error = FsModeError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl FromStr for FsOwner {
    type Err = FsModeError;

    fn from_str(s: &str) -> Result<Self, FsModeError> {
        let parts: Vec<&str> = s.split(':').collect();
        if parts.len() != 2 {
            return Err(FsModeError::InvalidOwner(s.to_string()));
        }

        let uid = parts[0].parse().map_err(|e| FsModeError::InvalidUid {
            input: parts[0].to_string(),
            source: e,
        })?;

        let gid = parts[1].parse().map_err(|e| FsModeError::InvalidGid {
            input: parts[1].to_string(),
            source: e,
        })?;

        Ok(Self { uid, gid })
    }
}

impl std::fmt::Display for FsOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.uid, self.gid)
    }
}

impl Serialize for FsMode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl FromStr for FsMode {
    type Err = FsModeError;

    fn from_str(s: &str) -> Result<Self, FsModeError> {
        // symbolic if it contains letters or dash
        if s.chars().any(|c| matches!(c, 'r' | 'w' | 'x' | '-')) {
            return Self::from_symbolic(s);
        }

        let norm = s.strip_prefix("0o").unwrap_or(s);
        let mode = u32::from_str_radix(norm, 8).map_err(|e| FsModeError::InvalidOctal {
            input: s.to_string(),
            source: e,
        })?;

        Self::try_new(mode)
    }
}

impl std::fmt::Debug for FsMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "0{:o}", self.0)
    }
}

impl std::fmt::Display for FsMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "0{:o}", self.0)
    }
}

impl From<FsMode> for u32 {
    fn from(mode: FsMode) -> u32 {
        mode.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::AbsolutePath;
    use clap::Parser;
    use nix::unistd::{getgid, getuid};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn beside(path: &Path) -> ConfinedFile {
        ConfinedFile::beside(AbsolutePath::new(path)).unwrap()
    }

    #[derive(Debug, Parser)]
    struct TestParser {
        #[arg(long)]
        mode: FsMode,
    }

    #[test]
    fn test_mode_const_validation() {
        const VALID: FsMode = FsMode::new(0o755);
        assert_eq!(Into::<u32>::into(VALID), 0o755);
    }

    #[test]
    #[should_panic(expected = "FsMode: value exceeds 0o7777")]
    fn test_mode_runtime_panic() {
        let invalid = 0o10000;
        let _ = FsMode::new(invalid);
    }

    #[test]
    fn test_permission_parsing() {
        let opts = TestParser::try_parse_from(["test", "--mode", "600"]).unwrap();
        assert_eq!(u32::from(opts.mode), 0o600); // 0o600 octal

        let opts = TestParser::try_parse_from(["test", "--mode", "0755"]).unwrap();
        assert_eq!(u32::from(opts.mode), 0o755);

        let opts = TestParser::try_parse_from(["test", "--mode", "0o644"]).unwrap();
        assert_eq!(u32::from(opts.mode), 0o644);
    }

    #[test]
    fn test_permission_parsing_errors() {
        assert!(TestParser::try_parse_from(["test", "--mode", "999"]).is_err());
        assert!(TestParser::try_parse_from(["test", "--mode", "abc"]).is_err());
        assert!(TestParser::try_parse_from(["test", "--mode", "0o70000"]).is_err());
    }

    #[test]
    fn test_symbolic_parsing() {
        // rw------- -> 600
        let mode: FsMode = "rw-------".parse().unwrap();
        assert_eq!(u32::from(mode), 0o600);

        // rwxr-xr-x -> 755
        let mode: FsMode = "rwxr-xr-x".parse().unwrap();
        assert_eq!(u32::from(mode), 0o755);
        // --x--x--x -> 111
        let mode: FsMode = "--x--x--x".parse().unwrap();
        assert_eq!(u32::from(mode), 0o111);
    }

    #[test]
    fn test_symbolic_parsing_errors() {
        assert!(matches!(
            "rwx".parse::<FsMode>(),
            Err(FsModeError::InvalidSymbolicLen(_))
        ));
        assert!(matches!(
            "rw-r--r-X".parse::<FsMode>(),
            Err(FsModeError::InvalidSymbolicChar { char: 'X', .. })
        ));
    }

    #[test]
    fn test_permissions_are_applied() {
        let tmp = tempfile::tempdir().unwrap();
        let output = tmp.path().join("secure_file");

        let writer = FileWriter::default();

        writer.atomic_write(&beside(&output), b"data").unwrap();

        let meta = fs::metadata(&output).unwrap();
        let mode = meta.permissions().mode();

        // Mask 0o777 to ignore file type bits
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_file_that_is_already_what_would_be_written_is_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let output = tmp.path().join("key");
        let written = |writer: FileWriter, content: &[u8]| {
            writer.atomic_write(&beside(&output), content).unwrap();
            let found = fs::metadata(&output).unwrap();
            (found.ino(), found.permissions().mode() & 0o7777)
        };

        let (first, _) = written(FileWriter::default(), b"content");
        assert_eq!(written(FileWriter::default(), b"content").0, first);

        // Every write goes to a new file that takes the place of the old.
        let (changed, _) = written(FileWriter::default(), b"changed");
        assert_ne!(changed, first);
        assert_eq!(fs::read(&output).unwrap(), b"changed");

        let readable = || FileWriter::new(FsMode::new(0o644), FsMode::new(0o755));
        let (permitted, mode) = written(readable(), b"changed");
        assert_ne!(permitted, changed);
        assert_eq!(mode, 0o644);

        // With no owner configured, a file is the running user's. Only a
        // user in a second group can hand one to somebody else here.
        let other = nix::unistd::getgroups().unwrap();
        if let Some(other) = other.into_iter().find(|group| *group != getgid()) {
            nix::unistd::chown(&output, None, Some(other)).unwrap();
            assert_ne!(written(readable(), b"changed").0, permitted);
            assert_eq!(fs::metadata(&output).unwrap().gid(), getgid().as_raw());
        }
    }

    #[test]
    fn every_new_directory_takes_the_configured_mode_and_existing_ones_keep_theirs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = AbsolutePath::new(tmp.path().join("root"));
        fs::create_dir_all(root.join("existing")).unwrap();
        fs::set_permissions(root.join("existing"), fs::Permissions::from_mode(0o755)).unwrap();
        let mode =
            |path: &str| fs::metadata(root.join(path)).unwrap().permissions().mode() & 0o7777;
        let owner = FsOwner::new(getuid().as_raw(), getgid().as_raw());
        let writer = FileWriter::new(FsMode::new(0o640), FsMode::new(0o750)).with_user(owner);

        let secret = ConfinedFile::beneath(root.clone(), "existing/a/b/c/secret".parse().unwrap());
        writer.atomic_write(&secret, b"data").unwrap();
        // A second write goes through the directories the first one made.
        writer.atomic_write(&secret, b"again").unwrap();

        assert_eq!(mode("existing"), 0o755);
        for created in ["existing/a", "existing/a/b", "existing/a/b/c"] {
            assert_eq!(mode(created), 0o750, "{created}");
        }
        assert_eq!(mode("existing/a/b/c/secret"), 0o640);
        assert_eq!(
            fs::read(root.join("existing/a/b/c/secret")).unwrap(),
            b"again"
        );
        let leftovers: Vec<_> = fs::read_dir(root.join("existing/a/b/c"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, ["secret"]);
    }

    #[test]
    fn a_failed_publication_leaves_no_temporary_file() {
        let tmp = tempfile::tempdir().unwrap();
        let taken = tmp.path().join("taken");
        fs::create_dir(&taken).unwrap();

        let result = FileWriter::default().atomic_write(&beside(&taken), b"data");

        assert!(matches!(result, Err(WriterError::Io(_))), "{result:?}");
        let entries: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(entries, ["taken"]);
    }

    #[test]
    fn test_fs_owner_parsing() {
        let owner: FsOwner = "1000:1000".parse().expect("should parse");
        assert_eq!(owner.uid, 1000);
        assert_eq!(owner.gid, 1000);

        assert!(matches!(
            "1000".parse::<FsOwner>(),
            Err(FsModeError::InvalidOwner(_))
        ));

        assert!(matches!(
            "abc:1000".parse::<FsOwner>(),
            Err(FsModeError::InvalidUid { .. })
        ));
    }

    #[test]
    fn test_writer_applies_ownership() {
        let tmp = tempfile::tempdir().unwrap();
        let path = beside(&tmp.path().join("owned_file"));

        let current_uid = getuid().as_raw();
        let current_gid = getgid().as_raw();

        let self_owner = FsOwner::new(current_uid, current_gid);
        let writer = FileWriter::default().with_user(self_owner);

        writer
            .atomic_write(&path, b"test")
            .expect("Should succeed chowning to self");

        if current_uid != 0 {
            let other_owner = FsOwner::new(current_uid + 1, current_gid);
            let writer = FileWriter::default().with_user(other_owner);

            let err = writer.atomic_write(&path, b"test").unwrap_err();

            match err {
                WriterError::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
                _ => panic!("Expected IO error"),
            }
        }
    }

    #[test]
    fn test_writer_recursive_directory_ownership() {
        let tmp = tempfile::tempdir().unwrap();
        let dst = ConfinedFile::beneath(
            AbsolutePath::new(tmp.path()),
            "subdir/file".parse().unwrap(),
        );

        let current_uid = getuid().as_raw();
        let current_gid = getgid().as_raw();

        if current_uid != 0 {
            let bad_owner = FsOwner::new(current_uid + 1, current_gid);
            let writer = FileWriter::default().with_user(bad_owner);

            let err = writer.atomic_write(&dst, b"data").unwrap_err();

            match err {
                WriterError::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
                _ => panic!("Expected PermissionDenied trying to chown directory"),
            }
        }
    }

    #[test]
    fn a_new_file_has_the_owner_that_is_expected_of_it() {
        let tmp = tempfile::tempdir().unwrap();
        for group in nix::unistd::getgroups().unwrap() {
            for mode in [0o700, 0o2700] {
                nix::unistd::chown(tmp.path(), None, Some(group)).unwrap();
                fs::set_permissions(tmp.path(), fs::Permissions::from_mode(mode)).unwrap();
                let dir = Dir::open(tmp.path()).unwrap();

                let new = Temporary::create(&dir, FsMode::new(0o600)).unwrap();
                let found = new.file.metadata().unwrap();
                let expected = FileWriter::default().owner_of_new_files(&dir).unwrap();
                assert_eq!((found.uid(), found.gid()), (expected.uid, expected.gid));
            }
        }
    }
}
