//! Directory handles for changes that must stay inside a directory.
//!
//! Every operation is a single entry of an open directory and never
//! follows a symbolic link, so a link placed beneath a trusted root cannot
//! send a change somewhere else.

use super::FsMode;
use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, openat, renameat};
use nix::sys::stat::{Mode, SFlag, fchmod, fstat, fstatat, mkdirat};
use nix::unistd::{Gid, UnlinkatFlags, unlinkat};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

pub(super) struct Dir(OwnedFd);

impl AsFd for Dir {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

fn mode(bits: FsMode) -> Mode {
    Mode::from_bits_truncate(u32::from(bits) as nix::libc::mode_t)
}

impl Dir {
    /// Opens a directory the caller trusts as configured, following links.
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let flags = OFlag::O_DIRECTORY | OFlag::O_RDONLY | OFlag::O_CLOEXEC;
        Ok(Self(nix::fcntl::open(path, flags, Mode::empty())?))
    }

    /// Opens the directory called `name`. Fails if `name` is anything else,
    /// a link to a directory included.
    pub(super) fn child(&self, name: &OsStr) -> io::Result<Self> {
        let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_RDONLY | OFlag::O_CLOEXEC;
        Ok(Self(openat(self, name, flags, Mode::empty())?))
    }

    /// Creates the directory `name` with exactly `permissions`. Fails with
    /// [`io::ErrorKind::AlreadyExists`] if the name is taken.
    pub(super) fn create_child(&self, name: &OsStr, permissions: FsMode) -> io::Result<Self> {
        mkdirat(self, name, mode(permissions))?;
        let child = self.child(name)?;
        // The mode given at creation is filtered by the umask.
        fchmod(&child, mode(permissions))?;
        Ok(child)
    }

    pub(super) fn is_link(&self, name: &OsStr) -> bool {
        fstatat(self, name, AtFlags::AT_SYMLINK_NOFOLLOW).is_ok_and(|stat| {
            SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT == SFlag::S_IFLNK
        })
    }

    /// The group of a file created here by a process that doesn't set one.
    pub(super) fn group_of_new_files(&self) -> io::Result<Gid> {
        let stat = fstat(self)?;
        let hands_down = !cfg!(target_os = "linux")
            || Mode::from_bits_truncate(stat.st_mode).contains(Mode::S_ISGID);
        Ok(if hands_down {
            Gid::from_raw(stat.st_gid)
        } else {
            Gid::effective()
        })
    }

    /// Opens `name` for reading. A link is refused, not followed, and
    /// nothing that is not a regular file makes this wait.
    pub(super) fn file(&self, name: &OsStr) -> io::Result<File> {
        let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
        Ok(File::from(openat(self, name, flags, Mode::empty())?))
    }

    /// Creates a new, uniquely named file with exactly `permissions`.
    pub(super) fn create_temporary(&self, permissions: FsMode) -> io::Result<(File, OsString)> {
        let flags =
            OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        loop {
            let unique = std::collections::hash_map::RandomState::new()
                .build_hasher()
                .finish();
            let name = OsString::from(format!(".tmp.{unique:016x}"));
            match openat(self, name.as_os_str(), flags, mode(permissions)) {
                Ok(fd) => {
                    fchmod(&fd, mode(permissions))?;
                    return Ok((File::from(fd), name));
                }
                Err(Errno::EEXIST) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Renames `from` to `to` inside this directory, replacing `to`. A link
    /// called `to` is replaced, not followed.
    pub(super) fn rename(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        Ok(renameat(self, from, self, to)?)
    }

    /// Removes the entry `name` unless it is a directory. A link is removed,
    /// not followed.
    pub(super) fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        Ok(unlinkat(self, name, UnlinkatFlags::NoRemoveDir)?)
    }

    pub(super) fn remove_dir(&self, name: &OsStr) -> io::Result<()> {
        Ok(unlinkat(self, name, UnlinkatFlags::RemoveDir)?)
    }

    pub(super) fn sync(&self) -> io::Result<()> {
        Ok(nix::unistd::fsync(self)?)
    }
}
