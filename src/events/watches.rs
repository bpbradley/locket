//! The paths a handler asks the filesystem monitor to watch.

use crate::path::{AbsolutePath, CanonicalPath};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// How far below a watched path changes are reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Depth {
    /// The path itself and, for a directory, its entries.
    Shallow,
    /// Everything beneath the directory.
    Recursive,
}

/// What to watch, with each directory at the greatest depth asked for.
/// Nothing is watched through a link, so only canonical paths are taken.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Watches {
    dirs: BTreeMap<AbsolutePath, Depth>,
    files: BTreeSet<AbsolutePath>,
    members: BTreeSet<AbsolutePath>,
}

impl Watches {
    /// Reports every change beneath `dir`.
    pub fn tree(&mut self, dir: CanonicalPath) {
        self.dir(dir.into(), Depth::Recursive);
    }

    /// Reports changes to `file` through two watches, since each misses
    /// what the other sees. The one on the file is lost when the file is
    /// deleted or replaced by a rename, which is how most editors save. The
    /// one on its directory never hears of a write made through another
    /// name for the file, such as a single file mounted into a container.
    pub fn file(&mut self, file: CanonicalPath) {
        // Only the root has no parent, and the root is not a file.
        if let Some(dir) = file.parent() {
            self.dir(dir, Depth::Shallow);
        }
        self.files.insert(file.into());
    }

    /// Reports a write to `file`, found beneath a watched tree, that is
    /// made through another name for it. The tree reports everything else
    /// about the file, so going without this watch costs only that.
    pub fn member(&mut self, file: impl AsRef<Path>) {
        self.members.insert(AbsolutePath::new(file));
    }

    pub fn merge(&mut self, other: Watches) {
        for (dir, depth) in other.dirs {
            self.dir(dir, depth);
        }
        self.files.extend(other.files);
        self.members.extend(other.members);
    }

    fn dir(&mut self, dir: AbsolutePath, depth: Depth) {
        let held = self.dirs.entry(dir).or_insert(depth);
        *held = (*held).max(depth);
    }

    /// The directories to register with the monitor. One beneath a
    /// recursive watch is left out, since that watch covers it.
    pub fn directories(&self) -> impl Iterator<Item = (&AbsolutePath, Depth)> {
        self.dirs
            .iter()
            .filter(|(dir, _)| !self.covered(dir))
            .map(|(dir, depth)| (dir, *depth))
    }

    /// The files to register on their own, each of which has to be there.
    pub fn files(&self) -> impl Iterator<Item = &AbsolutePath> {
        self.files.iter()
    }

    /// The files of trees to register on their own, where the monitor
    /// allows it. A file that [`Watches::files`] names is left out.
    pub fn members(&self) -> impl Iterator<Item = &AbsolutePath> {
        self.members.difference(&self.files)
    }

    fn covered(&self, dir: &AbsolutePath) -> bool {
        dir.ancestors()
            .skip(1)
            .any(|above| self.dirs.get(above) == Some(&Depth::Recursive))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::Fixture;

    #[test]
    fn overlapping_directories_are_registered_once_at_the_greatest_depth() {
        let fx = Fixture::new();
        let file = |rel: &str| CanonicalPath::try_new(fx.write(rel, "")).unwrap();
        let dir = |rel: &str| CanonicalPath::try_new(fx.root().join(rel)).unwrap();
        let path = |rel: &str| AbsolutePath::new(fx.root().join(rel));

        let mut watches = Watches::default();
        watches.file(file("app/app.env"));
        watches.file(file("app/other.env"));
        watches.file(file("tpl/sub/pinned"));
        watches.tree(dir("tpl"));
        file("tpl/sub/deeper/file");
        watches.tree(dir("tpl/sub/deeper"));
        watches.member(path("tpl/sub/pinned"));
        watches.member(path("tpl/found"));

        let mut other = Watches::default();
        other.file(file("conf/one"));
        other.tree(dir("conf"));
        watches.merge(other);

        let directories: Vec<_> = watches
            .directories()
            .map(|(dir, depth)| (dir.clone(), depth))
            .collect();
        assert_eq!(
            directories,
            [
                (path("app"), Depth::Shallow),
                (path("conf"), Depth::Recursive),
                (path("tpl"), Depth::Recursive),
            ]
        );
        let files: Vec<_> = watches.files().cloned().collect();
        assert_eq!(
            files,
            ["app/app.env", "app/other.env", "conf/one", "tpl/sub/pinned"].map(path)
        );
        let members: Vec<_> = watches.members().cloned().collect();
        assert_eq!(members, [path("tpl/found")]);
    }
}
