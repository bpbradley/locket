//! Batches of filesystem changes handled after startup.

use super::*;
use crate::events::StoppableHandler;
use crate::provider::Interruptible;
use crate::secrets::manager::RETRIES;
use crate::testing::wait_for_content;
use crate::watch::{FsWatcher, WatchError};
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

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
        // Only the watch on the directory reports this.
        let draft = fx.template("key.draft", "replaced {{ test:user }}");
        std::fs::rename(&draft, &key).unwrap();
        wait_for_content(&output, Some("replaced admin")).await;

        // The file put in its place is watched itself as well.
        let alias = fx.root().join("alias-of-replacement");
        std::fs::hard_link(&key, &alias).unwrap();
        std::fs::write(&alias, "{{ test:pass }}").unwrap();
        wait_for_content(&output, Some("hunter2")).await;

        std::fs::remove_file(&key).unwrap();
        wait_for_content(&output, None).await;

        std::fs::write(&key, "{{ test:user }}").unwrap();
        wait_for_content(&output, Some("admin")).await;
    })
    .await;
}

#[tokio::test]
async fn a_directory_put_in_the_place_of_a_watched_one_is_watched() {
    let fx = Fixture::new();
    let key = fx.template("conf/key", "{{ test:user }}");
    let mut manager =
        SecretFileManager::new(fx.config(&["@{root}/templates/conf/key"]), provider()).unwrap();
    manager.inject_all().await.unwrap();

    let output = fx.out().join("key");
    watched(manager, async {
        let conf = key.parent().unwrap();
        let next = fx.template("next/key", "next {{ test:user }}");
        std::fs::rename(conf, conf.with_file_name("old")).unwrap();
        std::fs::rename(next.parent().unwrap(), conf).unwrap();
        wait_for_content(&output, Some("next admin")).await;

        std::fs::write(&key, "edited {{ test:user }}").unwrap();
        wait_for_content(&output, Some("edited admin")).await;
    })
    .await;
}

#[tokio::test]
async fn a_directory_put_in_the_place_of_a_file_in_a_tree_is_followed() {
    let fx = Fixture::new();
    let entry = fx.template("app/entry", "{{ test:user }}");
    let mut manager =
        SecretFileManager::new(fx.config(&["@{root}/templates/app/"]), provider()).unwrap();
    manager.inject_all().await.unwrap();

    watched(manager, async {
        std::fs::remove_file(&entry).unwrap();
        fx.template("app/entry/first", "first {{ test:user }}");
        wait_for_content(&fx.out().join("entry/first"), Some("first admin")).await;

        // A file written into a directory made after that batch is only
        // reported while the monitor still follows what is created here.
        std::fs::create_dir(entry.join("later")).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        fx.template("app/entry/later/key", "later {{ test:user }}");
        wait_for_content(&fx.out().join("entry/later/key"), Some("later admin")).await;
    })
    .await;
}

#[tokio::test]
async fn every_file_of_a_directory_source_is_watched_itself() {
    let fx = Fixture::new();
    fx.template("app/key", "{{ test:user }}");
    let mut manager =
        SecretFileManager::new(fx.config(&["@{root}/templates/app/"]), provider()).unwrap();
    manager.inject_all().await.unwrap();

    watched(manager, async {
        let later = fx.template("app/sub/later", "{{ test:user }}");
        wait_for_content(&fx.out().join("sub/later"), Some("admin")).await;

        // Written through another name for the same file, as when a
        // container is given a single file as a bind mount inside a
        // mounted directory. The watch on the directory does not report
        // this.
        for (file, output) in [
            (later, "sub/later"),
            (fx.root().join("templates/app/key"), "key"),
        ] {
            let alias = fx.root().join("alias");
            std::fs::hard_link(&file, &alias).unwrap();
            std::fs::write(&alias, "{{ test:pass }}").unwrap();
            wait_for_content(&fx.out().join(output), Some("hunter2")).await;
            std::fs::remove_file(&alias).unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn a_directory_of_a_tree_that_cannot_be_watched_stops_the_start() {
    if nix::unistd::Uid::effective().is_root() {
        return;
    }
    let fx = Fixture::new();
    let key = fx.template("app/closed/key", "{{ test:user }}");
    let mut manager =
        SecretFileManager::new(fx.config(&["@{root}/templates/app/"]), provider()).unwrap();
    manager.inject_all().await.unwrap();

    let closed = key.parent().unwrap();
    let mode = |mode| std::fs::set_permissions(closed, Permissions::from_mode(mode)).unwrap();
    mode(0o311);
    let watcher = FsWatcher::new(Duration::from_millis(20), manager);
    let started = tokio::time::timeout(Duration::from_secs(2), watcher.run()).await;
    mode(0o755);

    assert!(matches!(started, Ok(Err(WatchError::Notify(_)))));
}

#[tokio::test]
async fn a_directory_also_reached_through_links_is_reported_under_its_own_name() {
    let fx = Fixture::new();
    // Which name a monitor that follows links reports depends on the
    // order the directory lists its entries in, so there are links made
    // before and after the directory they lead to.
    let app = fx.root().join("templates/app");
    let link = |name: &str| std::os::unix::fs::symlink("real", app.join(name)).unwrap();
    std::fs::create_dir_all(&app).unwrap();
    link("before");
    fx.template("app/real/first", "first");
    link("after");
    let mut manager =
        SecretFileManager::new(fx.config(&["@{root}/templates/app/"]), provider()).unwrap();
    manager.inject_all().await.unwrap();

    watched(manager, async {
        fx.template("app/real/second", "second");
        wait_for_content(&fx.out().join("real/second"), Some("second")).await;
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
    manager
        .handle(&Changes::from_iter([changed(&second), changed(&renamed)]))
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

#[tokio::test]
async fn a_removal_that_fails_is_tried_again_a_few_times_then_waits_for_a_source_to_change() {
    let fx = Fixture::new();
    let first = fx.template("app/first", "{{ test:user }}");
    let second = fx.template("app/second", "{{ test:pass }}");
    let mut manager =
        SecretFileManager::new(fx.config(&["app/=@{root}/templates/app/"]), provider()).unwrap();
    manager.inject_all().await.unwrap();
    assert_eq!(manager.retry_at(), None);

    // No removal passes a link, so one in place of the output directory
    // makes every removal fail.
    let (dir, aside) = (fx.out().join("app"), fx.root().join("aside"));
    let block = || {
        std::fs::rename(&dir, &aside).unwrap();
        std::os::unix::fs::symlink(&aside, &dir).unwrap();
    };
    let clear = || {
        std::fs::remove_file(&dir).unwrap();
        std::fs::rename(&aside, &dir).unwrap();
    };

    // A failure that passes. The next attempt needs no event.
    block();
    std::fs::remove_file(&first).unwrap();
    manager.handle(&touched([&first])).await.unwrap();
    assert!(manager.retry_at().is_some());
    clear();
    manager.retry().await.unwrap();
    assert_eq!(fx.outputs(), tree([("app/second", "hunter2")]));
    assert_eq!(manager.retry_at(), None);

    // A failure that stays. The attempts run out.
    block();
    std::fs::remove_file(&second).unwrap();
    manager.handle(&touched([&second])).await.unwrap();
    let mut attempts = 0;
    while manager.retry_at().is_some() {
        manager.retry().await.unwrap();
        attempts += 1;
    }
    assert_eq!(attempts, RETRIES.len());
    clear();
    assert_eq!(fx.outputs(), tree([("app/second", "hunter2")]));

    // The file is still known to be in the way. When its source returns,
    // the new content replaces it, and no late attempt removes that.
    std::fs::write(&second, "returned").unwrap();
    manager.handle(&touched([&second])).await.unwrap();
    manager.retry().await.unwrap();
    assert_eq!(fx.outputs(), tree([("app/second", "returned")]));
    assert_eq!(manager.retry_at(), None);
}

#[tokio::test]
async fn a_write_that_fails_is_tried_again_a_few_times_then_waits_for_its_source_to_change() {
    let fx = Fixture::new();
    let key = fx.template("app/key", "{{ test:user }}");
    let provider = provider();
    let mut manager = SecretFileManager::new(
        fx.config(&["app/=@{root}/templates/app/"]),
        provider.clone(),
    )
    .unwrap();
    manager.inject_all().await.unwrap();

    // A failure that passes. The next attempt needs no event.
    provider.set_outage(true);
    std::fs::write(&key, "{{ test:pass }}").unwrap();
    manager.handle(&touched([&key])).await.unwrap();
    assert_eq!(fx.outputs(), tree([("app/key", "admin")]));
    assert!(manager.retry_at().is_some());

    // A batch about another source is no further attempt.
    let asked = provider.fetch_calls();
    let other = fx.template("app/other", "plain");
    manager.handle(&touched([&other])).await.unwrap();
    assert_eq!(provider.fetch_calls(), asked);

    provider.set_outage(false);
    manager.retry().await.unwrap();
    assert_eq!(
        fx.outputs(),
        tree([("app/key", "hunter2"), ("app/other", "plain")])
    );
    assert_eq!(manager.retry_at(), None);

    // A failure that stays. The attempts run out.
    provider.set_outage(true);
    std::fs::write(&key, "{{ test:user }}").unwrap();
    manager.handle(&touched([&key])).await.unwrap();
    let mut attempts = 0;
    while manager.retry_at().is_some() {
        manager.retry().await.unwrap();
        attempts += 1;
    }
    assert_eq!(attempts, RETRIES.len());
    assert_eq!(fx.outputs()["app/key"], "hunter2");

    // The changed source fails as well, which is a failure of its own.
    std::fs::write(&key, "again {{ test:user }}").unwrap();
    manager.handle(&touched([&key])).await.unwrap();
    assert!(manager.retry_at().is_some());
    provider.set_outage(false);
    manager.retry().await.unwrap();
    assert_eq!(fx.outputs()["app/key"], "again admin");
}

#[tokio::test]
async fn a_source_published_unresolved_is_resolved_once_the_provider_answers() {
    let fx = Fixture::new();
    fx.template("key", "{{ test:user }}");
    let provider = provider();
    let config = fx
        .config(&["@{root}/templates/key"])
        .with_failure_policy(InjectFailurePolicy::Passthrough);
    let mut manager = SecretFileManager::new(config, provider.clone()).unwrap();

    provider.set_outage(true);
    manager.inject_all().await.unwrap();
    assert_eq!(fx.outputs(), tree([("key", "{{ test:user }}")]));
    assert!(manager.retry_at().is_some());

    provider.set_outage(false);
    manager.retry().await.unwrap();
    assert_eq!(fx.outputs(), tree([("key", "admin")]));
    assert_eq!(manager.retry_at(), None);
}

#[tokio::test]
async fn a_refresh_that_waits_for_the_provider_can_be_stopped() {
    let fx = Fixture::new();
    let key = fx.template("key", "{{ test:user }}");
    let (provider, stop) = (provider(), CancellationToken::new());
    let config = fx
        .config(&["@{root}/templates/key"])
        .with_failure_policy(InjectFailurePolicy::Passthrough);
    let interruptible = Interruptible::new(provider.clone(), stop.clone());
    let mut manager = SecretFileManager::new(config, Arc::new(interruptible)).unwrap();
    manager.inject_all().await.unwrap();

    provider.set_silent(true);
    let handler = StoppableHandler::new(manager, stop.clone());
    let watcher = FsWatcher::new(Duration::from_millis(20), handler);
    let stopping = async {
        std::fs::write(&key, "{{ test:pass }}").unwrap();
        provider.asked(2).await;
        stop.cancel();
    };
    let ended = async { tokio::join!(watcher.run(), stopping).0 };
    let ended = tokio::time::timeout(Duration::from_secs(5), ended).await;

    assert!(ended.expect("the refresh ends").is_ok());
    // The provider did not fail, so nothing is passed through unresolved.
    assert_eq!(fx.outputs(), tree([("key", "admin")]));
}

#[tokio::test]
async fn a_later_failed_removal_gets_attempts_of_its_own() {
    let fx = Fixture::new();
    let first = fx.template("app/first", "{{ test:user }}");
    let other = fx.template("web/other", "{{ test:pass }}");
    let mut manager = SecretFileManager::new(
        fx.config(&["app/=@{root}/templates/app/", "web/=@{root}/templates/web/"]),
        provider(),
    )
    .unwrap();
    manager.inject_all().await.unwrap();

    // A link in place of an output directory makes every removal in it
    // fail.
    let aside = |name: &str| fx.root().join(format!("{name}-aside"));
    let block = |name: &str| {
        std::fs::rename(fx.out().join(name), aside(name)).unwrap();
        std::os::unix::fs::symlink(aside(name), fx.out().join(name)).unwrap();
    };

    block("app");
    std::fs::remove_file(&first).unwrap();
    manager.handle(&touched([&first])).await.unwrap();
    while manager.retry_at().is_some() {
        manager.retry().await.unwrap();
    }

    block("web");
    std::fs::remove_file(&other).unwrap();
    manager.handle(&touched([&other])).await.unwrap();
    assert!(manager.retry_at().is_some());

    std::fs::remove_file(fx.out().join("web")).unwrap();
    std::fs::rename(aside("web"), fx.out().join("web")).unwrap();
    manager.retry().await.unwrap();
    assert!(!fx.out().join("web/other").exists());
}

#[tokio::test]
async fn a_directory_emptied_under_an_absolute_destination_makes_way_for_a_file() {
    let fx = Fixture::new();
    fx.template("tree/kept", "kept");
    let pinned = fx.template("pinned", "pinned");
    let mut manager = SecretFileManager::new(
        fx.config(&[
            "@{root}/templates/tree/",
            "{root}/out/common/nested=@{root}/templates/pinned",
        ]),
        provider(),
    )
    .unwrap();
    manager.inject_all().await.unwrap();

    std::fs::remove_file(&pinned).unwrap();
    manager.handle(&touched([&pinned])).await.unwrap();
    let common = fx.template("tree/common", "a file now");
    manager.handle(&touched([&common])).await.unwrap();

    assert_eq!(
        fx.outputs(),
        tree([("kept", "kept"), ("common", "a file now")])
    );
}

#[tokio::test]
async fn a_directory_a_tree_route_fills_stays_when_another_route_empties_it() {
    let fx = Fixture::new();
    let passing = fx.template("outer/inner/passing", "passing");
    std::fs::create_dir(fx.root().join("templates/inner")).unwrap();
    let mut manager = SecretFileManager::new(
        fx.config(&[
            "@{root}/templates/outer/",
            "inner/=@{root}/templates/inner/",
        ]),
        provider(),
    )
    .unwrap();
    manager.inject_all().await.unwrap();

    std::fs::remove_file(&passing).unwrap();
    manager.handle(&touched([&passing])).await.unwrap();

    assert!(fx.outputs().is_empty());
    assert!(fx.out().join("inner").is_dir());
}
