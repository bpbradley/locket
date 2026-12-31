//! The filesystem monitor, and what it is kept watching while paths are
//! moved, replaced and removed.

use super::WatchError;
use super::reports::{REPORTED, ROOM, Reports, channel};
use crate::events::{Changes, Depth, FsEvent, Watches};
use crate::path::AbsolutePath;
use notify::{Config, RecommendedWatcher, RecursiveMode, WatchPathConfig, Watcher};
use std::collections::BTreeMap;
use std::io;
use std::ops::Bound;
use std::path::Path;
use std::sync::Arc;
use tracing::{debug, info, warn};
use walkdir::WalkDir;

/// Whether a watch stays with the file or directory it was put on, wherever
/// that moves, as with inotify. Every other monitor watches the path.
const FOLLOWS_MOVES: bool = cfg!(target_os = "linux");

/// What a path is watched for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// Leads to a source. A watch on the source is lost or misplaced when
    /// something above it is moved or replaced, and only the directory
    /// above that reports it.
    Above,
    Directory(Depth),
    File,
}

impl Role {
    /// Whether the monitor needs a watch on such a path. One that watches
    /// paths reports a file with its directory.
    fn is_watched(self) -> bool {
        FOLLOWS_MOVES || matches!(self, Self::Directory(_))
    }

    /// Whether `path` holds what this role is about. What is reached
    /// through a link belongs to another path.
    ///
    /// # Errors
    /// The path may not be looked up, so what it holds is not known.
    fn fits(self, path: &Path) -> io::Result<bool> {
        match std::fs::canonicalize(path) {
            Ok(found) if found == path => Ok(match self {
                Self::Above | Self::Directory(_) => path.is_dir(),
                Self::File => path.is_file(),
            }),
            Err(error)
                if error.kind() == io::ErrorKind::PermissionDenied
                    && !path.ancestors().any(Path::is_symlink) =>
            {
                Err(error)
            }
            Ok(_) | Err(_) => Ok(false),
        }
    }

    fn mode(self) -> RecursiveMode {
        match self {
            Self::Directory(Depth::Recursive) => RecursiveMode::Recursive,
            Self::Above | Self::Directory(Depth::Shallow) | Self::File => {
                RecursiveMode::NonRecursive
            }
        }
    }
}

/// Every path to watch. A directory comes before what is beneath it.
struct Scope(BTreeMap<AbsolutePath, Role>);

impl Scope {
    fn new(watches: &Watches) -> Self {
        let mut roles = BTreeMap::new();
        for (dir, _) in watches.directories() {
            for above in dir.ancestors().skip(1) {
                roles.insert(AbsolutePath::new(above), Role::Above);
            }
        }
        let directories = watches
            .directories()
            .map(|(dir, depth)| (dir, Role::Directory(depth)));
        let files = watches.files().map(|file| (file, Role::File));
        for (path, role) in directories.chain(files) {
            roles.insert(path.clone(), role);
        }
        Self(roles)
    }

    fn iter(&self) -> impl Iterator<Item = (&AbsolutePath, Role)> {
        self.0.iter().map(|(path, role)| (path, *role))
    }

    /// The paths to watch at or beneath `top`.
    fn within(&self, top: &AbsolutePath) -> impl Iterator<Item = (&AbsolutePath, Role)> {
        self.0
            .range::<AbsolutePath, _>((Bound::Included(top), Bound::Unbounded))
            .take_while(move |(path, _)| path.starts_with(top))
            .map(|(path, role)| (path, *role))
    }

    fn trees(&self) -> impl Iterator<Item = &AbsolutePath> {
        self.iter()
            .filter(|(_, role)| *role == Role::Directory(Depth::Recursive))
            .map(|(path, _)| path)
    }

    /// Whether `path` lies beneath a tree.
    fn is_in_tree(&self, path: &Path) -> bool {
        path.ancestors()
            .skip(1)
            .any(|above| self.0.get(above) == Some(&Role::Directory(Depth::Recursive)))
    }

    /// Whether anything that is watched can change with `path`. A watched
    /// directory also reports entries nobody asked about.
    fn concerns(&self, path: &Path) -> bool {
        self.0.contains_key(path) || self.is_in_tree(path)
    }
}

pub(super) struct Monitor {
    watcher: RecommendedWatcher,
    reports: Reports,
    scope: Arc<Scope>,
    /// Whether a directory could not be watched. Nothing reports when it
    /// can be, so every batch tries again until it is.
    incomplete: bool,
}

impl Monitor {
    /// Starts watching. A source that is not there or cannot be watched is
    /// an error. A directory above one, or a file of a tree, is not.
    pub(super) fn new(watches: &Watches) -> Result<Self, WatchError> {
        let scope = Arc::new(Scope::new(watches));
        let (watcher, reports) = connect(&scope)?;
        let mut monitor = Self {
            watcher,
            reports,
            scope,
            incomplete: false,
        };
        monitor.start()?;
        Ok(monitor)
    }

    fn start(&mut self) -> Result<(), WatchError> {
        let scope = Arc::clone(&self.scope);
        let mut above = Vec::new();
        for (path, role) in scope.iter() {
            if role == Role::Above {
                above.extend(self.watch(path, role).err());
                continue;
            }
            if !path.exists() {
                return Err(WatchError::SourceMissing(path.to_path_buf()));
            }
            self.watch(path, role)?;
            info!(?path, ?role, "watching for changes");
        }
        if let Some(error) = self.reports.failure() {
            return Err(error.into());
        }
        // Last, since every directory matters more when the number of
        // watches is limited.
        let files: Vec<_> = scope
            .trees()
            .flat_map(|tree| self.watch_files(tree))
            .collect();

        if let Some(error) = above.first() {
            warn!(
                directories = above.len(),
                %error,
                "could not watch every directory above the sources; a source goes unwatched once one of these moves or is replaced"
            );
        }
        if let Some(error) = files.first() {
            warn!(
                files = files.len(),
                %error,
                "could not watch every file of a directory source on its own; a write made through another name for such a file, like a single file mounted into a container, goes unseen"
            );
        }
        Ok(())
    }

    /// The next report, or `None` once the monitor is gone.
    pub(super) async fn next(&mut self) -> Option<FsEvent> {
        self.reports.next().await
    }

    /// Watches what is now at every path that `changes` may have moved,
    /// replaced or brought back.
    ///
    /// This comes before anyone looks at what changed, so nothing written
    /// after that look goes unreported. Returns what to look at: everything
    /// once a directory that went unwatched is watched again, since nothing
    /// was reported from it meanwhile.
    pub(super) async fn follow(&mut self, changes: Changes) -> Changes {
        if !FOLLOWS_MOVES {
            return changes;
        }
        let scope = Arc::clone(&self.scope);
        if changes.everything() {
            self.reconnect().await;
        }
        let was_incomplete = std::mem::take(&mut self.incomplete);
        let refused = self.reports.failure().is_some();
        if was_incomplete || refused || changes.everything() {
            for (path, role) in scope.iter() {
                self.watch_again(path, role);
            }
            for tree in scope.trees() {
                self.watch_files_again(tree);
            }
        }
        // Also after a full walk. That does not find a file in a directory that
        // cannot be listed.
        for touched in changes.outermost() {
            for (path, role) in scope.within(touched) {
                self.watch_again(path, role);
                if role == Role::Directory(Depth::Recursive) {
                    self.watch_files_again(path);
                }
            }
            if scope.is_in_tree(touched) {
                self.watch_files_again(touched);
            }
        }

        self.incomplete |= self.reports.failure().is_some();
        if was_incomplete && !self.incomplete {
            Changes::from_iter([FsEvent::Overflow])
        } else {
            changes
        }
    }

    /// Drops every watch. A lost report can leave one on something that has
    /// moved away, and nothing tells which.
    ///
    /// Removing them one by one would not do: the kernel reports each
    /// removal, and for thousands of them it loses reports again.
    async fn reconnect(&mut self) {
        let (watcher, reports) = match connect(&self.scope) {
            Ok(connected) => connected,
            Err(error) => {
                warn!(%error, "could not start watching afresh after reports were lost; changes to something that has moved away may still count");
                return;
            }
        };
        self.watcher = watcher;
        // The reports end once the old watcher is gone. Until then its
        // watches count towards the limit the new ones need room under.
        let mut ending = std::mem::replace(&mut self.reports, reports);
        while ending.next().await.is_some() {}
    }

    fn watch_again(&mut self, path: &AbsolutePath, role: Role) {
        match (self.watch(path, role), role) {
            (Ok(()), _) => {}
            (Err(error), Role::Directory(_)) => {
                warn!(?path, %error, "could not watch a directory again");
                self.incomplete = true;
            }
            (Err(error), Role::Above | Role::File) => {
                debug!(?path, %error, "could not watch a path again");
            }
        }
    }

    fn watch_files_again(&mut self, top: &Path) {
        let refused = self.watch_files(top);
        if let Some(error) = refused.first() {
            debug!(?top, files = refused.len(), %error, "could not watch files on their own");
        }
    }

    /// Watches every file of a tree that is at or beneath `top` on its own.
    /// The tree does not report a write made through another name for a
    /// file, such as a single file mounted into a container. Returns why
    /// files were refused.
    fn watch_files(&mut self, top: &Path) -> Vec<notify::Error> {
        if !Role::File.is_watched() {
            return Vec::new();
        }
        let scope = Arc::clone(&self.scope);
        WalkDir::new(top)
            .follow_root_links(false)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_file() && scope.is_in_tree(entry.path()))
            .filter_map(|file| self.watch(file.path(), Role::File).err())
            .collect()
    }

    /// Watches `path` as long as something fitting is there. When there is
    /// not, the directory above reports what comes. A path that may not be
    /// looked up keeps the watch it has.
    fn watch(&mut self, path: &Path, role: Role) -> notify::Result<()> {
        if !role.is_watched() {
            return Ok(());
        }
        if !role.fits(path)? {
            let _ = self.watcher.unwatch(path);
            return Ok(());
        }
        let config = WatchPathConfig::new(role.mode()).with_dereference_symlinks(false);
        self.watcher.watch_with(path, config)
    }
}

/// A watcher without any watches, and what it reports of `scope`.
fn connect(scope: &Arc<Scope>) -> notify::Result<(RecommendedWatcher, Reports)> {
    let (inbox, reports) = channel(ROOM);
    let scope = Arc::clone(scope);
    // A directory reached through a link would be reported under the link's
    // name, and nothing beneath a tree is read through a link.
    let config = Config::default()
        .with_follow_symlinks(false)
        .with_event_kinds(REPORTED);
    let watcher = RecommendedWatcher::new(
        move |report| inbox.leave(report, |path| scope.concerns(path)),
        config,
    )?;
    Ok((watcher, reports))
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
