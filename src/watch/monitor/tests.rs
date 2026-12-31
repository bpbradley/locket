//! Moves, replacements and removals of watched paths, on real inotify.

use super::*;
use crate::path::CanonicalPath;
use crate::testing::Fixture;
use nix::fcntl::{AT_FDCWD, RenameFlags, renameat2};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// A monitor over a fixture, driven the way the event loop drives it.
struct Watched {
    fx: Fixture,
    monitor: Monitor,
    lost: bool,
}

impl Watched {
    fn new(fx: Fixture, trees: &[&str], files: &[&str]) -> Self {
        let mut watches = Watches::default();
        let found = |rel: &str| CanonicalPath::try_new(fx.root().join(rel)).unwrap();
        for tree in trees {
            watches.tree(found(tree));
        }
        for file in files {
            watches.file(found(file));
        }
        Self {
            monitor: Monitor::new(&watches).unwrap(),
            fx,
            lost: false,
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.fx.root().join(rel)
    }

    fn rename(&self, from: &str, to: &str) {
        fs::rename(self.path(from), self.path(to)).unwrap();
    }

    /// Handles batches until nothing more is reported, and returns the
    /// paths they named.
    async fn settle(&mut self) -> BTreeSet<PathBuf> {
        let mut named = BTreeSet::new();
        loop {
            let mut batch = Vec::new();
            while let Ok(report) =
                tokio::time::timeout(Duration::from_millis(40), self.monitor.next()).await
            {
                batch.push(report.expect("the monitor runs"));
            }
            if batch.is_empty() {
                return named;
            }
            let changes: Changes = batch.into_iter().collect();
            self.lost |= changes.everything();
            named.extend(changes.touched().map(|path| path.to_path_buf()));
            self.monitor.follow(&changes).await;
        }
    }

    /// Whether an edit made at `rel` is reported for `heard`. Reports can be
    /// late, so an edit that seems to go unseen is made again.
    async fn hears_through(&mut self, rel: &str, heard: &str) -> bool {
        let heard = self.path(heard);
        for _ in 0..20 {
            self.settle().await;
            self.fx.write(rel, "edited");
            if self.settle().await.contains(&heard) {
                return true;
            }
        }
        false
    }

    async fn hears(&mut self, rel: &str) -> bool {
        self.hears_through(rel, rel).await
    }

    /// Whether an edit of each file is reported.
    async fn hears_all(&mut self, files: impl IntoIterator<Item = String>) -> bool {
        let mut unheard: Vec<String> = files.into_iter().collect();
        for _ in 0..20 {
            self.settle().await;
            for rel in &unheard {
                self.fx.write(rel, "edited");
            }
            let named = self.settle().await;
            unheard.retain(|rel| !named.contains(&self.path(rel)));
            if unheard.is_empty() {
                return true;
            }
        }
        false
    }
}

fn allow(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[tokio::test]
async fn what_moved_away_and_came_back_is_watched() {
    for apart in [false, true] {
        let fx = Fixture::new();
        fx.write("tree/sub/file", "");
        let file = fx.write("dir/file", "");
        fs::hard_link(file, fx.root().join("alias")).unwrap();
        let mut watched = Watched::new(fx, &["tree"], &["dir/file"]);

        for path in ["tree", "dir/file"] {
            watched.rename(path, "aside");
            if apart {
                watched.settle().await;
            }
            watched.rename("aside", path);
        }

        assert!(watched.hears("tree/sub/file").await);
        assert!(watched.hears_through("alias", "dir/file").await);
    }
}

#[tokio::test]
async fn a_replaced_tree_is_left_behind_for_good() {
    let fx = Fixture::new();
    fx.write("app/gone/file", "");
    for dir in 0..40 {
        fx.write(format!("app/{dir}/in/file"), "");
        fx.write(format!("next/{dir}/in/file"), "");
    }
    let mut watched = Watched::new(fx, &["app"], &[]);

    fs::remove_dir_all(watched.path("app/gone")).unwrap();
    watched.settle().await;
    watched.rename("app", "old");
    watched.rename("next", "app");
    watched.settle().await;

    watched.fx.write("old/0/in/file", "edited");
    fs::remove_dir_all(watched.path("old")).unwrap();
    assert_eq!(watched.settle().await, BTreeSet::new());
    let edited = (0..40).map(|dir| format!("app/{dir}/in/file"));
    assert!(watched.hears_all(edited).await);
}

#[tokio::test]
async fn swapped_trees_are_both_watched() {
    let fx = Fixture::new();
    fx.write("one/first/file", "");
    fx.write("two/second/file", "");
    let mut watched = Watched::new(fx, &["one", "two"], &[]);

    watched.rename("one", "aside");
    watched.rename("two", "one");
    watched.rename("aside", "two");

    assert!(watched.hears("one/second/file").await);
    assert!(watched.hears("two/first/file").await);
}

#[tokio::test]
async fn a_tree_that_was_a_file_for_a_while_is_picked_up_again() {
    let fx = Fixture::new();
    fx.write("app/file", "");
    let mut watched = Watched::new(fx, &["app"], &[]);

    fs::remove_dir_all(watched.path("app")).unwrap();
    watched.fx.write("app", "");
    fs::hard_link(watched.path("app"), watched.path("alias")).unwrap();
    watched.settle().await;
    watched.fx.write("alias", "not a file of the tree");
    assert_eq!(watched.settle().await, BTreeSet::new());
    fs::remove_file(watched.path("app")).unwrap();
    watched.settle().await;
    fs::create_dir(watched.path("app")).unwrap();

    assert!(watched.hears("app/file").await);
}

#[tokio::test]
async fn a_link_in_the_place_of_a_watched_path_is_not_watched_through() {
    for replaced in ["above/dir/app", "above", "file"] {
        let fx = Fixture::new();
        fx.write("above/dir/app/key", "");
        fx.write("file", "");
        for elsewhere in ["elsewhere/key", "elsewhere/dir/app/key"] {
            fx.write(elsewhere, "");
        }
        let mut watched = Watched::new(fx, &["above/dir/app"], &["file"]);

        watched.rename(replaced, "aside");
        let target = match replaced {
            "file" => "elsewhere/key",
            _ => "elsewhere",
        };
        symlink(watched.path(target), watched.path(replaced)).unwrap();
        watched.settle().await;
        for elsewhere in ["elsewhere/key", "elsewhere/dir/app/key"] {
            watched.fx.write(elsewhere, "edited");
        }
        assert_eq!(watched.settle().await, BTreeSet::new(), "{replaced}");

        fs::remove_file(watched.path(replaced)).unwrap();
        watched.rename("aside", replaced);
        assert!(watched.hears("above/dir/app/key").await, "{replaced}");
        assert!(watched.hears("file").await, "{replaced}");
    }
}

#[tokio::test]
async fn a_tree_replaced_while_it_is_first_registered_is_watched() {
    let fx = Fixture::new();
    for dir in 0..500 {
        fs::create_dir_all(fx.root().join(format!("app/{dir}"))).unwrap();
        fs::create_dir_all(fx.root().join(format!("next/{dir}"))).unwrap();
    }
    let (app, next) = (fx.root().join("app"), fx.root().join("next"));
    let registered = AtomicBool::new(false);
    let mut watched = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !registered.load(Ordering::SeqCst) {
                let exchange = RenameFlags::RENAME_EXCHANGE;
                renameat2(AT_FDCWD, &app, AT_FDCWD, &next, exchange).unwrap();
                std::thread::sleep(Duration::from_micros(100));
            }
        });
        let watched = Watched::new(fx, &["app"], &[]);
        registered.store(true, Ordering::SeqCst);
        watched
    });

    let edited = (0..500).step_by(10).map(|dir| format!("app/{dir}/file"));
    assert!(watched.hears_all(edited).await);
}

#[tokio::test]
async fn directories_made_while_reports_are_lost_are_watched() {
    let fx = Fixture::new();
    let mut noise = ["app/one", "app/two"].map(|rel| fs::File::create(fx.write(rel, "")).unwrap());
    fx.write("app/leaves/file", "");
    let mut watched = Watched::new(fx, &["app"], &[]);

    // The kernel folds repeated reports about one file into one.
    for dir in 0..100 {
        for _ in 0..1000 {
            for file in &mut noise {
                std::io::Write::write_all(file, b"x").unwrap();
            }
        }
        fs::create_dir(watched.path(&format!("app/{dir}"))).unwrap();
    }
    watched.rename("app/leaves", "left");
    watched.settle().await;
    assert!(watched.lost);

    let edited = (0..100).map(|dir| format!("app/{dir}/file"));
    assert!(watched.hears_all(edited).await);
    watched.fx.write("left/file", "edited");
    assert_eq!(watched.settle().await, BTreeSet::new());
}

#[tokio::test]
async fn registering_a_tree_of_many_directories_loses_no_reports() {
    let fx = Fixture::new();
    for dir in 0..20_000 {
        fs::create_dir_all(fx.root().join(format!("app/{}/{dir}", dir % 200))).unwrap();
    }
    let mut watched = Watched::new(fx, &["app"], &[]);
    watched.settle().await;
    watched
        .monitor
        .follow(&[FsEvent::Overflow].into_iter().collect())
        .await;

    assert!(watched.hears("app/199/19999/file").await);
    assert!(!watched.lost);
}

#[tokio::test]
async fn a_directory_above_or_a_file_that_cannot_be_watched_does_not_stop_the_start() {
    if nix::unistd::Uid::effective().is_root() {
        return;
    }
    let fx = Fixture::new();
    fx.write("closed/app/file", "");
    let hidden = fx.write("closed/app/hidden", "");
    let closed = fx.root().join("closed");
    let mode = |mode| fs::set_permissions(&closed, fs::Permissions::from_mode(mode)).unwrap();

    fs::set_permissions(hidden, fs::Permissions::from_mode(0o000)).unwrap();
    mode(0o311);
    let mut watched = Watched::new(fx, &["closed/app"], &[]);
    let heard = watched.hears("closed/app/file").await;
    mode(0o755);

    assert!(heard);
}

#[tokio::test]
async fn entries_nobody_asked_about_are_not_reported() {
    let fx = Fixture::new();
    fx.write("dir/file", "");
    let mut watched = Watched::new(fx, &[], &["dir/file"]);

    for unrelated in ["dir/sibling", "beside", "other/file"] {
        watched.fx.write(unrelated, "");
    }

    assert_eq!(watched.settle().await, BTreeSet::new());
    assert!(watched.hears("dir/file").await);
}

#[tokio::test]
async fn a_directory_that_can_only_be_watched_later_is_watched_then() {
    let fx = Fixture::new();
    fx.write("tree/file", "");
    let alias = fx.write("alias", "");
    let mut watched = Watched::new(fx, &["tree"], &[]);

    let late = watched.path("tree/late");
    fs::DirBuilder::new().mode(0o300).create(&late).unwrap();
    fs::hard_link(alias, late.join("file")).unwrap();
    watched.settle().await;
    allow(&late, 0o700);

    assert!(watched.hears("tree/file").await);
    assert!(watched.hears_through("alias", "tree/late/file").await);
    assert!(watched.hears("tree/late/new").await);
}

#[tokio::test]
async fn a_tree_that_comes_back_unreadable_is_watched_later() {
    let fx = Fixture::new();
    fx.write("tree/file", "");
    fx.write("other/file", "");
    let mut watched = Watched::new(fx, &["tree", "other"], &[]);

    let tree = watched.path("tree");
    fs::remove_dir_all(&tree).unwrap();
    fs::DirBuilder::new().mode(0o300).create(&tree).unwrap();
    watched.settle().await;
    allow(&tree, 0o700);

    assert!(watched.hears("other/file").await);
    assert!(watched.hears("tree/file").await);
}

#[tokio::test]
async fn a_tree_that_cannot_be_looked_up_for_a_while_stays_watched() {
    let fx = Fixture::new();
    fx.write("tree/file", "");
    fx.write("above/other/file", "");
    let mut watched = Watched::new(fx, &["tree", "above/other"], &[]);

    let (late, above) = (watched.path("tree/late"), watched.path("above"));
    fs::DirBuilder::new().mode(0o300).create(&late).unwrap();
    allow(&above, 0o600);
    watched.settle().await;
    allow(&late, 0o700);
    watched.fx.write("tree/file", "edited");
    watched.settle().await;
    allow(&above, 0o700);

    assert!(watched.hears("above/other/new").await);
}

#[tokio::test]
async fn a_file_is_watched_although_its_directory_cannot_be_listed() {
    let fx = Fixture::new();
    fx.write("tree/closed/file", "");
    let alias = fx.write("alias", "");
    let mut watched = Watched::new(fx, &["tree"], &[]);

    let (closed, late) = (watched.path("tree/closed"), watched.path("tree/late"));
    allow(&closed, 0o300);
    fs::DirBuilder::new().mode(0o300).create(&late).unwrap();
    watched.settle().await;
    fs::hard_link(alias, closed.join("new")).unwrap();
    let heard = watched.hears_through("alias", "tree/closed/new").await;
    allow(&closed, 0o700);

    assert!(heard);
}

#[tokio::test]
async fn a_link_to_where_nobody_may_look_is_not_tried_again() {
    for replaced in ["above/tree", "above"] {
        let fx = Fixture::new();
        fx.write("above/tree/file", "");
        fx.write("elsewhere/file", "");
        let mut watched = Watched::new(fx, &["above/tree"], &[]);

        let elsewhere = watched.path("elsewhere");
        allow(&elsewhere, 0o600);
        watched.rename(replaced, "aside");
        symlink(elsewhere.join("file"), watched.path(replaced)).unwrap();
        watched.settle().await;
        allow(&elsewhere, 0o700);

        assert!(!watched.monitor.incomplete, "{replaced}");
    }
}
