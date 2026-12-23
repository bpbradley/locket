//! Batches of filesystem changes handled after startup.

use super::*;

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
