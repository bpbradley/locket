//! The paths registered with the filesystem monitor, and what was at each
//! of them when it was registered.

use super::WatchError;
use crate::events::{Changes, Depth, Watches};
use crate::path::AbsolutePath;
use notify::{RecursiveMode, Watcher};
use std::collections::BTreeMap;
use std::fs::Metadata;
use std::ops::Bound;
use std::os::unix::fs::MetadataExt;
use tracing::{debug, info, warn};

/// A file or directory, whatever name it is reached by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity {
    device: u64,
    inode: u64,
}

impl Identity {
    fn of(found: &Metadata) -> Self {
        Self {
            device: found.dev(),
            inode: found.ino(),
        }
    }
}

/// What a watched path is expected to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Directory(Depth),
    File,
}

impl Kind {
    fn mode(self) -> RecursiveMode {
        match self {
            Self::Directory(Depth::Recursive) => RecursiveMode::Recursive,
            Self::Directory(Depth::Shallow) | Self::File => RecursiveMode::NonRecursive,
        }
    }

    /// Whether `found`, read without following a link, is of this kind. A
    /// link is of neither.
    fn is(self, found: &Metadata) -> bool {
        match self {
            Self::Directory(_) => found.is_dir(),
            Self::File => found.is_file(),
        }
    }
}

struct Watch {
    kind: Kind,
    /// What the monitor follows for this path, when that is known.
    held: Option<Identity>,
}

/// A monitor together with what it was asked to watch.
pub(super) struct Registered<M> {
    monitor: M,
    watches: BTreeMap<AbsolutePath, Watch>,
}

impl<M: Watcher> Registered<M> {
    /// Registers what `watches` asks for. A directory or file that is not
    /// there is an error. A member that cannot be watched is not.
    pub(super) fn new(monitor: M, watches: &Watches) -> Result<Self, WatchError> {
        let mut registered = Self {
            monitor,
            watches: BTreeMap::new(),
        };

        let directories = watches
            .directories()
            .map(|(dir, depth)| (dir, Kind::Directory(depth)));
        let files = watches.files().map(|file| (file, Kind::File));
        for (path, kind) in directories.chain(files) {
            if !path.exists() {
                return Err(WatchError::SourceMissing(path.to_path_buf()));
            }
            registered.register(path, kind)?;
            info!(?path, ?kind, "watching for changes");
        }

        let refused: Vec<notify::Error> = watches
            .members()
            .filter_map(|file| registered.register(file, Kind::File).err())
            .collect();
        if let Some(error) = refused.first() {
            warn!(
                files = refused.len(),
                %error,
                "could not watch every file of a directory source on its own; a write made through another name for such a file, like a single file mounted into a container, goes unseen"
            );
        }
        Ok(registered)
    }

    fn register(&mut self, path: &AbsolutePath, kind: Kind) -> notify::Result<()> {
        let registered = self.monitor.watch(path, kind.mode());
        let held = match registered {
            Ok(()) => present(path, kind),
            Err(_) => None,
        };
        self.watches.insert(path.clone(), Watch { kind, held });
        registered
    }

    /// Registers again each watched path at or beneath one that `changes`
    /// names, where another file or directory is there now.
    ///
    /// inotify follows what was at a path when it was registered, wherever
    /// that moves to. After a replacement it reports the old object under
    /// this path's name, and nothing reports the new one. A path that still
    /// holds what was registered is left alone.
    ///
    /// This comes before the handler looks at the batch, so nothing written
    /// after its look goes unreported.
    pub(super) fn renew(&mut self, changes: &Changes) {
        // Every other monitor follows the path.
        if !cfg!(target_os = "linux") {
            return;
        }

        let Self { monitor, watches } = self;
        if changes.everything() {
            for (path, watch) in watches.iter_mut() {
                watch.renew(monitor, path);
            }
            return;
        }
        for touched in changes.touched() {
            // A path sorts right before everything beneath it, so a
            // directory is registered before the files inside it.
            let from = (Bound::Included(touched), Bound::Unbounded);
            let beneath = watches
                .range_mut::<AbsolutePath, _>(from)
                .take_while(|(path, _)| path.starts_with(touched));
            for (path, watch) in beneath {
                watch.renew(monitor, path);
            }
        }
    }
}

/// What is at `path` when it is of `kind`.
fn present(path: &AbsolutePath, kind: Kind) -> Option<Identity> {
    let found = std::fs::symlink_metadata(path).ok()?;
    kind.is(&found).then(|| Identity::of(&found))
}

impl Watch {
    fn renew(&mut self, monitor: &mut impl Watcher, path: &AbsolutePath) {
        // What was registered may come back to a path that holds nothing.
        let Ok(found) = std::fs::symlink_metadata(path) else {
            return;
        };

        if !self.kind.is(&found) {
            self.misplaced(monitor, path);
            return;
        }
        let found = Identity::of(&found);
        if self.held == Some(found) {
            return;
        }

        // The watch on what used to be here would go on reporting it under
        // this name.
        let _ = monitor.unwatch(path);
        match monitor.watch(path, self.kind.mode()) {
            Ok(()) => {
                debug!(?path, "watching what replaced a watched path");
                self.held = Some(found);
            }
            Err(error) => {
                self.held = None;
                match self.kind {
                    Kind::Directory(_) => {
                        warn!(?path, %error, "could not watch a replaced directory again");
                    }
                    Kind::File => debug!(?path, %error, "could not watch a replaced file again"),
                }
            }
        }
    }

    /// Something of another kind took the path, a link included. It is not
    /// registered.
    fn misplaced(&mut self, monitor: &mut impl Watcher, path: &AbsolutePath) {
        if self.held.take().is_none() {
            return;
        }
        if let Kind::Directory(_) = self.kind {
            // The monitor drops a replaced file on its own, but not a
            // directory that nothing above it reports.
            let _ = monitor.unwatch(path);
            warn!(
                ?path,
                "a watched directory was replaced by something that is not one; nothing here is watched until a directory takes its place"
            );
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::events::FsEvent;
    use crate::testing::Fixture;
    use notify::{Config, WatcherKind};
    use std::path::{Path, PathBuf};

    #[derive(Debug, PartialEq)]
    enum Asked {
        Watch(PathBuf, RecursiveMode),
        Unwatch(PathBuf),
    }

    /// Records what it is asked to do.
    #[derive(Default)]
    struct Recorder(Vec<Asked>);

    impl Watcher for Recorder {
        fn new<F: notify::EventHandler>(_: F, _: Config) -> notify::Result<Self> {
            Ok(Self::default())
        }

        fn watch(&mut self, path: &Path, mode: RecursiveMode) -> notify::Result<()> {
            self.0.push(Asked::Watch(path.to_path_buf(), mode));
            Ok(())
        }

        fn unwatch(&mut self, path: &Path) -> notify::Result<()> {
            self.0.push(Asked::Unwatch(path.to_path_buf()));
            Ok(())
        }

        fn kind() -> WatcherKind {
            WatcherKind::NullWatcher
        }
    }

    /// A tree with one member, registered.
    fn tree(fx: &Fixture) -> (PathBuf, PathBuf, Registered<Recorder>) {
        let member = fx.write("tree/member", "");
        let tree = member.parent().unwrap().to_path_buf();
        let mut watches = Watches::default();
        watches.tree(AbsolutePath::new(&tree));
        watches.member(&member);
        let registered = Registered::new(Recorder::default(), &watches).unwrap();
        (tree, member, registered)
    }

    /// What the monitor was asked since the last look, after a batch
    /// naming `paths`.
    fn renewed(registered: &mut Registered<Recorder>, paths: &[&Path]) -> Vec<Asked> {
        registered.monitor.0.clear();
        let changes = paths
            .iter()
            .map(|path| FsEvent::Changed(AbsolutePath::new(path)))
            .collect();
        registered.renew(&changes);
        std::mem::take(&mut registered.monitor.0)
    }

    #[test]
    fn a_path_that_holds_what_was_registered_is_left_alone() {
        let fx = Fixture::new();
        let (tree, member, mut registered) = tree(&fx);

        assert_eq!(renewed(&mut registered, &[&tree, &member]), []);

        // Lost reports name nothing, so every path is looked at. Asking
        // for a tree again walks all of it, which loses reports again.
        registered.monitor.0.clear();
        registered.renew(&[FsEvent::Overflow].into_iter().collect());
        assert_eq!(registered.monitor.0, []);
    }

    #[test]
    fn a_replaced_directory_is_registered_again_with_the_files_inside_it() {
        let fx = Fixture::new();
        let (tree, member, mut registered) = tree(&fx);

        std::fs::rename(&tree, tree.with_file_name("old")).unwrap();
        fx.write("tree/member", "");

        // The watches on the directory that moved away go first: they
        // would report it under this name.
        assert_eq!(
            renewed(&mut registered, &[&tree]),
            [
                Asked::Unwatch(tree.clone()),
                Asked::Watch(tree.clone(), RecursiveMode::Recursive),
                Asked::Unwatch(member.clone()),
                Asked::Watch(member.clone(), RecursiveMode::NonRecursive),
            ]
        );
        assert_eq!(renewed(&mut registered, &[&tree]), []);
    }

    #[test]
    fn what_is_not_of_the_kind_registered_is_not_watched() {
        let fx = Fixture::new();
        let (tree, member, mut registered) = tree(&fx);

        // Asking for a directory inside a tree by itself would make the
        // monitor stop following the directories created in it.
        std::fs::remove_file(&member).unwrap();
        std::fs::create_dir(&member).unwrap();
        assert_eq!(renewed(&mut registered, &[&member]), []);

        std::fs::remove_dir(&member).unwrap();
        std::os::unix::fs::symlink(".", &member).unwrap();
        assert_eq!(renewed(&mut registered, &[&member]), []);

        std::fs::rename(&tree, tree.with_file_name("old")).unwrap();
        std::os::unix::fs::symlink("old", &tree).unwrap();
        assert_eq!(
            renewed(&mut registered, &[&tree]),
            [Asked::Unwatch(tree.clone())]
        );
    }
}
