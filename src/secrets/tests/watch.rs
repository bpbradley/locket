//! Batches of filesystem changes handled after startup.

use super::*;
use crate::testing::wait_for_content;
use crate::watch::FsWatcher;
use std::time::Duration;

/// Runs the real watcher over `manager` for as long as `steps` takes. The
/// watcher is polled first, so its watches are in place before the first
/// step.
async fn watched(manager: SecretFileManager, steps: impl Future<Output = ()>) {
    let watcher = FsWatcher::new(Duration::from_millis(20), manager);
    tokio::select! {
        biased;
        stopped = watcher.run() => panic!("the watcher stopped: {:?}", stopped.err()),
        () = steps => {}
    }
}

#[tokio::test]
async fn a_file_source_is_watched_itself_and_through_its_directory() {
    let fx = Fixture::new();
    let key = fx.template("key", "{{ test:user }}");
    let provider = provider();
    let mut manager =
        SecretFileManager::new(fx.config(&["@{root}/templates/key"]), provider.clone()).unwrap();
    manager.inject_all().await.unwrap();

    // The directory reports its other files too. They cost nothing.
    let sibling = fx.template("sibling", "{{ test:pass }}");
    manager.handle(&touched([&sibling])).await.unwrap();
    assert_eq!(provider.fetch_calls(), 1);

    let output = fx.out().join("key");
    watched(manager, async {
        // Written through another name for the same file, as when a
        // container is given a single file as a bind mount. Only the watch
        // on the file reports this.
        let alias = fx.root().join("alias");
        std::fs::hard_link(&key, &alias).unwrap();
        std::fs::write(&alias, "{{ test:pass }}").unwrap();
        wait_for_content(&output, Some("hunter2")).await;

        // Saved the way most editors do: written beside, then renamed over.
        // From here on only the watch on the directory reports anything.
        let draft = fx.template("key.draft", "replaced {{ test:user }}");
        std::fs::rename(&draft, &key).unwrap();
        wait_for_content(&output, Some("replaced admin")).await;

        std::fs::remove_file(&key).unwrap();
        wait_for_content(&output, None).await;

        std::fs::write(&key, "{{ test:user }}").unwrap();
        wait_for_content(&output, Some("admin")).await;
    })
    .await;
}

#[tokio::test]
async fn the_real_monitor_reports_what_a_quiet_period_undid() {
    let fx = Fixture::new();
    let first = fx.template("app/first", "{{ test:user }}");
    let second = fx.template("app/second", "{{ test:pass }}");
    let mut manager =
        SecretFileManager::new(fx.config(&["app/=@{root}/templates/app/"]), provider()).unwrap();
    manager.inject_all().await.unwrap();

    watched(manager, async {
        std::fs::write(&first, "rewritten").unwrap();
        std::fs::remove_file(&first).unwrap();
        let renamed = second.with_file_name("renamed");
        std::fs::rename(&second, &renamed).unwrap();
        std::fs::remove_file(&renamed).unwrap();

        for output in ["app/first", "app/second", "app/renamed"] {
            wait_for_content(&fx.out().join(output), None).await;
        }
    })
    .await;
}

#[tokio::test]
async fn what_a_quiet_period_undid_is_still_looked_at() {
    let fx = Fixture::new();
    let first = fx.template("app/first", "{{ test:user }}");
    let second = fx.template("app/second", "{{ test:pass }}");
    let mut manager =
        SecretFileManager::new(fx.config(&["app/=@{root}/templates/app/"]), provider()).unwrap();
    manager.inject_all().await.unwrap();
    assert_eq!(
        fx.outputs(),
        tree([("app/first", "admin"), ("app/second", "hunter2")])
    );
    let changed = |path: &Path| FsEvent::Changed(AbsolutePath::new(path));

    std::fs::write(&first, "rewritten").unwrap();
    std::fs::remove_file(&first).unwrap();
    manager
        .handle(&Changes::from_iter([changed(&first), changed(&first)]))
        .await
        .unwrap();
    assert_eq!(fx.outputs(), tree([("app/second", "hunter2")]));

    let renamed = fx.root().join("templates/app/renamed");
    std::fs::rename(&second, &renamed).unwrap();
    std::fs::remove_file(&renamed).unwrap();
    let moved = FsEvent::Moved {
        from: AbsolutePath::new(&second),
        to: AbsolutePath::new(&renamed),
    };
    manager
        .handle(&Changes::from_iter([moved, changed(&renamed)]))
        .await
        .unwrap();
    assert!(fx.outputs().is_empty());
}

#[tokio::test]
async fn lost_events_are_made_up_for_by_looking_at_every_source() {
    let fx = Fixture::new();
    let edited = fx.template("app/edited", "{{ test:user }}");
    let removed = fx.template("app/removed", "plain");
    fx.template("key", "{{ test:user }}");
    let mut manager = SecretFileManager::new(
        fx.config(&["app/=@{root}/templates/app/", "@{root}/templates/key"]),
        provider(),
    )
    .unwrap();
    manager.inject_all().await.unwrap();

    std::fs::write(&edited, "{{ test:pass }}").unwrap();
    std::fs::remove_file(&removed).unwrap();
    fx.template("app/added", "added");
    manager
        .handle(&Changes::from_iter([FsEvent::Overflow]))
        .await
        .unwrap();

    assert_eq!(
        fx.outputs(),
        tree([
            ("app/added", "added"),
            ("app/edited", "hunter2"),
            ("key", "admin")
        ])
    );
}
