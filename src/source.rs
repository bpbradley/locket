//! Disk inputs. A [`SourcePath`] as configured, what it names when a
//! plan is built, and bounded reads of files.

use crate::path::{AbsolutePath, CanonicalPath, PathError, well_formed};
use crate::secrets::{MemSize, SecretError};
use nix::errno::Errno;
use nix::fcntl::{OFlag, openat};
use nix::sys::stat::Mode;
use std::collections::BTreeSet;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use walkdir::WalkDir;

/// The path of a source on disk, exactly as configured.
///
/// Validation is lexical. Existence, file kind and link targets are decided
/// when a plan is built, so parsing never touches the disk.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourcePath(PathBuf);

impl SourcePath {
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, PathError> {
        let path = path.into();
        well_formed(&path)?;
        Ok(Self(path))
    }
    pub fn as_path(&self) -> &Path {
        &self.0
    }
    pub fn to_str(&self) -> Result<&str, PathError> {
        self.0.to_str().ok_or(PathError::NotUtf8)
    }
}

impl FromStr for SourcePath {
    type Err = PathError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl AsRef<Path> for SourcePath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl fmt::Display for SourcePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.display().fmt(f)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedFile {
    path: CanonicalPath,
    configured: SourcePath,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedDirectory(CanonicalPath);

#[derive(Debug, Clone)]
pub(crate) enum ResolvedSource {
    File(ResolvedFile),
    Directory(ResolvedDirectory),
}

impl ResolvedSource {
    /// Follows symbolic links. A relative path is relative to the working
    /// directory.
    pub(crate) fn find(configured: &SourcePath) -> Result<Self, SecretError> {
        let path = CanonicalPath::try_new(configured)?;
        let kind = std::fs::metadata(&path)?.file_type();

        if kind.is_dir() {
            Ok(Self::Directory(ResolvedDirectory(path)))
        } else if kind.is_file() {
            Ok(Self::File(ResolvedFile {
                path,
                configured: configured.clone(),
            }))
        } else {
            Err(SecretError::UnsupportedSource(
                configured.as_path().to_path_buf(),
            ))
        }
    }
}

impl ResolvedFile {
    #[cfg(any(feature = "exec", feature = "compose"))]
    pub(crate) fn find(configured: &SourcePath) -> Result<Self, SecretError> {
        match ResolvedSource::find(configured)? {
            ResolvedSource::File(file) => Ok(file),
            ResolvedSource::Directory(_) => Err(SecretError::NotRegularFile(
                configured.as_path().to_path_buf(),
            )),
        }
    }

    /// The file name as it was configured. A symbolic link contributes its
    /// own name, not the name of its target.
    pub(crate) fn name(&self) -> Result<&str, SecretError> {
        self.configured
            .as_path()
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                SecretError::Parse(format!(
                    "Could not derive a valid filename from path: {:?}",
                    self.configured.as_path()
                ))
            })
    }

    pub(crate) fn into_path(self) -> CanonicalPath {
        self.path
    }
}

impl ResolvedDirectory {
    pub(crate) fn into_path(self) -> CanonicalPath {
        self.0
    }
}

/// The regular files at or beneath one path, as they are on disk now.
/// Links are neither followed nor reported.
#[derive(Debug)]
pub(crate) struct Survey {
    root: AbsolutePath,
    files: BTreeSet<CanonicalPath>,
    unseen: Vec<PathBuf>,
}

impl Survey {
    pub(crate) fn of(root: AbsolutePath) -> Self {
        let mut files = BTreeSet::new();
        let mut unseen = Vec::new();

        for entry in WalkDir::new(&root).follow_root_links(false) {
            match entry {
                Ok(entry) if entry.file_type().is_file() => {
                    match CanonicalPath::try_new(entry.path()) {
                        Ok(path) if path.as_path() == entry.path() => {
                            files.insert(path);
                        }
                        // Reached through a link, or gone again already.
                        Ok(_) | Err(SecretError::SourceMissing(_)) => {}
                        Err(_) => unseen.push(entry.into_path()),
                    }
                }
                Ok(_) => {}
                // Nothing exists beneath something that is not a directory.
                Err(e)
                    if matches!(
                        e.io_error().map(io::Error::kind),
                        Some(io::ErrorKind::NotFound | io::ErrorKind::NotADirectory)
                    ) => {}
                Err(e) => unseen.push(e.path().unwrap_or(&root).to_path_buf()),
            }
        }

        Self {
            root,
            files,
            unseen,
        }
    }

    /// Looks at every path. One that the survey before it covers is not
    /// looked at twice.
    pub(crate) fn of_all(paths: BTreeSet<AbsolutePath>) -> Vec<Self> {
        let mut surveys: Vec<Self> = Vec::new();
        // Paths order by component, so everything beneath a path follows it
        // directly.
        for path in paths {
            if !surveys.last().is_some_and(|last| last.covers(&path)) {
                surveys.push(Self::of(path));
            }
        }
        surveys
    }

    pub(crate) fn files(&self) -> &BTreeSet<CanonicalPath> {
        &self.files
    }

    pub(crate) fn unseen(&self) -> &[PathBuf] {
        &self.unseen
    }

    /// Whether this tells if a file is at `path`. It does not for what could
    /// not be looked at.
    fn covers(&self, path: &Path) -> bool {
        path.starts_with(&self.root) && !self.unseen.iter().any(|hidden| path.starts_with(hidden))
    }

    /// Whether `path` was found missing.
    pub(crate) fn rules_out(&self, path: &Path) -> bool {
        self.covers(path) && !self.files.contains(path)
    }
}

/// Opens `path` without following a link at any component. The path held
/// none when it was resolved, so a link found now has taken the place of
/// the file or of a directory above it.
fn open(path: &CanonicalPath) -> nix::Result<File> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let search = OFlag::O_PATH;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let search = OFlag::O_RDONLY;
    let enter = search | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let read = OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;

    let mut names = path.components().filter_map(|component| match component {
        Component::Normal(name) => Some(name),
        _ => None,
    });
    let file = names.next_back().ok_or(Errno::EISDIR)?;
    let mut dir = nix::fcntl::open("/", enter, Mode::empty())?;
    for name in names {
        dir = openat(&dir, name, enter, Mode::empty())?;
    }
    openat(&dir, file, read, Mode::empty()).map(File::from)
}

/// Reads a regular file in one pass, refusing more than `limit` bytes.
///
/// Every check is made on the one open handle, so replacing the path
/// meanwhile changes nothing. The open never blocks on a FIFO.
pub(crate) fn read(path: &CanonicalPath, limit: MemSize) -> Result<String, SecretError> {
    let too_large = |size: u64| SecretError::SourceTooLarge {
        path: path.to_path_buf(),
        size,
        limit: limit.bytes,
    };

    let file = open(path).map_err(|e| match e {
        Errno::ENOENT => SecretError::SourceMissing(path.to_path_buf()),
        Errno::ELOOP | Errno::ENOTDIR => SecretError::NotRegularFile(path.to_path_buf()),
        e => SecretError::Io(e.into()),
    })?;

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(SecretError::NotRegularFile(path.to_path_buf()));
    }
    if meta.len() > limit.bytes {
        return Err(too_large(meta.len()));
    }

    // The recorded size is not reliable. A file size can change after the check,
    // and some filesystems report no size at all, so the read is bounded
    // by itself. Reading one byte past the limit means the content is too large.
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    let read = file
        .take(limit.bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    let read = u64::try_from(read).unwrap_or(u64::MAX);
    if read > limit.bytes {
        return Err(too_large(read));
    }

    String::from_utf8(bytes).map_err(|_| SecretError::InvalidUtf8(path.to_path_buf()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Fixture;
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

    fn canonical(path: &std::path::Path) -> CanonicalPath {
        CanonicalPath::try_new(path).unwrap()
    }

    fn limit(bytes: u64) -> MemSize {
        MemSize { bytes }
    }

    #[test]
    fn reads_are_bounded_by_what_is_actually_read() {
        let fx = Fixture::new();
        let exact = canonical(&fx.write("exact", "12345678"));
        let empty = canonical(&fx.write("empty", ""));

        assert_eq!(read(&exact, limit(8)).unwrap(), "12345678");
        assert_eq!(read(&empty, limit(0)).unwrap(), "");
        assert_eq!(read(&exact, MemSize::MAX).unwrap(), "12345678");
        assert!(matches!(
            read(&exact, limit(7)),
            Err(SecretError::SourceTooLarge {
                size: 8,
                limit: 7,
                ..
            })
        ));

        // procfs reports a size of zero for files that have content, the
        // way a file that grows after the size check would.
        let unsized_file = canonical(std::path::Path::new("/proc/self/status"));
        assert_eq!(std::fs::metadata(&unsized_file).unwrap().len(), 0);
        assert!(matches!(
            read(&unsized_file, limit(16)),
            Err(SecretError::SourceTooLarge {
                size: 17,
                limit: 16,
                ..
            })
        ));
    }

    #[test]
    fn a_path_that_stopped_being_a_regular_file_is_refused_without_blocking() {
        let fx = Fixture::new();
        let path = canonical(&fx.write("input", "content"));

        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            read(&path, MemSize::MAX),
            Err(SecretError::SourceMissing(missing)) if missing == path.as_path()
        ));

        nix::unistd::mkfifo(path.as_path(), nix::sys::stat::Mode::S_IRWXU).unwrap();
        assert!(matches!(
            read(&path, MemSize::MAX),
            Err(SecretError::NotRegularFile(_))
        ));

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(matches!(
            read(&path, MemSize::MAX),
            Err(SecretError::NotRegularFile(_))
        ));
    }

    #[test]
    fn what_a_link_leads_to_is_not_looked_at() {
        let fx = Fixture::new();
        let elsewhere = fx.root().join("elsewhere");
        let link = AbsolutePath::new(fx.root().join("link"));
        std::fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
        let allow =
            |mode| std::fs::set_permissions(&elsewhere, Permissions::from_mode(mode)).unwrap();

        allow(0o300);
        let survey = Survey::of(link);
        allow(0o700);

        assert!(survey.unseen().is_empty());
    }

    #[test]
    fn a_path_beneath_a_file_is_known_to_be_missing() {
        let fx = Fixture::new();
        let source = AbsolutePath::new(fx.write("app", "a file").join("key"));
        assert!(Survey::of(source.clone()).rules_out(&source));
    }

    #[test]
    fn a_file_keeps_the_name_it_was_configured_with() {
        let fx = Fixture::new();
        fx.write("v3.pem", "key");
        std::os::unix::fs::symlink(fx.root().join("v3.pem"), fx.root().join("current.pem"))
            .unwrap();
        nix::unistd::mkfifo(&fx.root().join("pipe"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        let find = |rel: &str| {
            let configured: SourcePath = fx.expand(&format!("{{root}}/{rel}")).parse().unwrap();
            ResolvedSource::find(&configured)
        };

        let ResolvedSource::File(link) = find("current.pem").unwrap() else {
            panic!("a link to a file is a file");
        };
        assert_eq!(link.name().unwrap(), "current.pem");
        assert_eq!(link.into_path().as_path(), fx.root().join("v3.pem"));

        assert!(matches!(
            find("templates"),
            Ok(ResolvedSource::Directory(_))
        ));
        assert!(matches!(find("absent"), Err(SecretError::SourceMissing(_))));
        assert!(matches!(
            find("pipe"),
            Err(SecretError::UnsupportedSource(_))
        ));
    }
}
