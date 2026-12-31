//! Planning, checked without writing anything. Change sets are carried out
//! on paper: every operation is reported back as the test decides.

use super::*;
use crate::testing::Fixture;
use std::os::unix::fs::PermissionsExt;

fn registry(fx: &Fixture, bindings: &[&str]) -> Registry {
    let config = fx.config(bindings);
    let mut registry = Registry::new(RouteTable::lower(&config.secrets, &config.out).unwrap());
    look(&mut registry, fx, "templates");
    registry
}

fn look(registry: &mut Registry, fx: &Fixture, path: &str) {
    registry.observe(&Survey::of(AbsolutePath::new(fx.root().join(path))));
}

fn beneath_root(path: &Path, root: impl AsRef<Path>) -> String {
    path.strip_prefix(root)
        .expect("fixtures stay beneath their root")
        .to_string_lossy()
        .into_owned()
}

fn source(fx: &Fixture, input: &Input) -> String {
    match input {
        Input::Inline(_) => "inline".to_string(),
        Input::Disk(path) => beneath_root(path, fx.root().join("templates")),
    }
}

/// What a change set asks for: destinations beneath the output root, and
/// the sources of newly blocked claims.
#[derive(Debug, Default, PartialEq, Eq)]
struct Planned {
    removed: Vec<String>,
    written: Vec<String>,
    blocked: Vec<String>,
}

fn planned(fx: &Fixture, changes: &ChangeSet) -> Planned {
    let dest = |placement: &Placement| beneath_root(&placement.dest.path(), fx.out());
    Planned {
        removed: changes
            .removals
            .iter()
            .map(|r| dest(&r.placement))
            .collect(),
        written: changes
            .materializations
            .values()
            .flatten()
            .map(|m| dest(&m.placement))
            .collect(),
        blocked: changes
            .conflicts
            .iter()
            .map(|conflict| source(fx, &conflict.blocked.input))
            .collect(),
    }
}

/// Plans, then reports every operation as done.
fn settle(registry: &mut Registry, fx: &Fixture) -> Planned {
    let changes = registry.plan();
    let planned = planned(fx, &changes);

    for removal in changes.removals {
        registry.record(&removal.outcome(Done::Removed));
    }
    for target in changes.materializations.into_values().flatten() {
        registry.record(&target.outcome(Done::Published(Published::Materialized)));
    }
    assert_consistent(registry);
    planned
}

fn owners(registry: &Registry, fx: &Fixture) -> Vec<(String, String)> {
    registry
        .outputs
        .values()
        .filter_map(|output| output.owner.as_ref())
        .map(|owner| {
            (
                beneath_root(&owner.placement.dest.path(), fx.out()),
                source(fx, &owner.placement.claim.input),
            )
        })
        .collect()
}

fn pairs<const N: usize>(pairs: [(&str, &str); N]) -> Vec<(String, String)> {
    pairs
        .into_iter()
        .map(|(dest, source)| (dest.to_string(), source.to_string()))
        .collect()
}

/// Each claim either owns its place or is blocked, each owner still claims
/// its place, and no owner writes through another owner's file.
fn assert_consistent(registry: &Registry) {
    let claims = registry.claims();

    for (place, asked) in &claims {
        for placement in asked {
            let owns = registry.owner(place.as_path()) == Some(placement);
            let blocked = registry.blocked.contains(&placement.claim);
            assert_ne!(owns, blocked, "{placement:?} at {place}");
        }
    }

    let owned: Vec<&PhysicalPath> = registry
        .outputs
        .iter()
        .filter(|(_, output)| output.owner.is_some())
        .map(|(place, _)| place)
        .collect();
    for place in &owned {
        let owner = registry.owner(place.as_path()).unwrap();
        assert!(claims[*place].contains(owner), "stale owner at {place}");
    }
    for pair in owned.windows(2) {
        assert!(
            !pair[0].contains(pair[1]),
            "{} owns through {}",
            pair[1],
            pair[0]
        );
    }
}

#[test]
fn ownership_does_not_depend_on_binding_or_scan_order() {
    let fx = Fixture::new();
    fx.template("tree/common", "");
    fx.template("tree/secure/db", "");
    fx.template("pinned", "");
    let bindings = [
        "inline/text=text",
        "exact=@{root}/templates/pinned",
        "general/=@{root}/templates/tree/",
        "specific/=@{root}/templates/tree/secure/",
    ];
    let looks = [
        "templates/tree",
        "templates/pinned",
        "templates/tree/secure/db",
        "templates",
    ];

    for turn in 0..bindings.len() {
        let (mut bindings, mut looks) = (bindings, looks);
        bindings.rotate_left(turn);
        looks.rotate_left(turn);

        let config = fx.config(&bindings);
        let mut registry = Registry::new(RouteTable::lower(&config.secrets, &config.out).unwrap());
        for path in looks {
            look(&mut registry, &fx, path);
        }

        assert_eq!(registry.conflicts(), []);
        assert_eq!(settle(&mut registry, &fx).written.len(), 4);
        assert_eq!(
            owners(&registry, &fx),
            pairs([
                ("exact", "pinned"),
                ("general/common", "tree/common"),
                ("inline/text", "inline"),
                ("specific/db", "tree/secure/db"),
            ])
        );
        assert_eq!(settle(&mut registry, &fx), Planned::default());
    }
}

#[test]
fn a_later_claim_waits_until_it_is_the_only_one_left() {
    let fx = Fixture::new();
    let a = fx.template("a/name", "");
    for empty in ["b", "c"] {
        std::fs::create_dir(fx.root().join("templates").join(empty)).unwrap();
    }
    let mut registry = registry(
        &fx,
        &[
            "x/=@{root}/templates/a/",
            "x/=@{root}/templates/b/",
            "x/=@{root}/templates/c/",
        ],
    );
    let written = || Planned {
        written: vec!["x/name".to_string()],
        ..Planned::default()
    };
    let blocked = |source: &str| Planned {
        blocked: vec![source.to_string()],
        ..Planned::default()
    };
    assert_eq!(settle(&mut registry, &fx), written());

    // B and C arrive one after the other. A keeps the destination.
    let b = fx.template("b/name", "");
    look(&mut registry, &fx, "templates/b/name");
    assert_eq!(settle(&mut registry, &fx), blocked("b/name"));
    fx.template("c/name", "");
    look(&mut registry, &fx, "templates/c");
    assert_eq!(settle(&mut registry, &fx), blocked("c/name"));
    assert_eq!(owners(&registry, &fx), pairs([("x/name", "a/name")]));

    // A goes away. Its output is removed, and with two claims left
    // neither of them publishes.
    std::fs::remove_file(a).unwrap();
    look(&mut registry, &fx, "templates/a/name");
    assert_eq!(
        settle(&mut registry, &fx),
        Planned {
            removed: vec!["x/name".to_string()],
            ..Planned::default()
        }
    );
    assert_eq!(owners(&registry, &fx), []);

    // B goes away too. C publishes although nothing happened to C.
    std::fs::remove_file(b).unwrap();
    look(&mut registry, &fx, "templates/b/name");
    assert_eq!(settle(&mut registry, &fx), written());
    assert_eq!(owners(&registry, &fx), pairs([("x/name", "c/name")]));
}

#[test]
fn a_file_and_a_path_beneath_it_are_never_owned_together() {
    let fx = Fixture::new();
    let pinned = fx.template("pinned", "");
    std::fs::create_dir(fx.root().join("templates/tree")).unwrap();
    let mut registry = registry(
        &fx,
        &[
            "general/=@{root}/templates/tree/",
            "general/common/nested=@{root}/templates/pinned",
        ],
    );
    settle(&mut registry, &fx);

    // A file arrives that would be written where the owner needs a
    // directory.
    fx.template("tree/common", "");
    look(&mut registry, &fx, "templates/tree/common");
    let changes = registry.plan();
    assert_eq!(planned(&fx, &changes).blocked, ["tree/common"]);
    assert_eq!(changes.conflicts[0].relation, Relation::Below);
    assert!(changes.removals.is_empty() && changes.materializations.is_empty());

    // The owner goes away. The newcomer has to wait for the removal, and
    // while that fails nothing is recorded and everything is planned again.
    std::fs::remove_file(pinned).unwrap();
    look(&mut registry, &fx, "templates/pinned");
    let changes = registry.plan();
    let waiting: Vec<_> = changes.materializations.values().flatten().collect();
    let removed = changes.removals[0].placement.dest.place();
    assert_eq!(waiting[0].after, std::slice::from_ref(removed));
    for removal in changes.removals {
        registry.record(&removal.outcome(Done::RemovalFailed));
    }
    for target in changes.materializations.into_values().flatten() {
        registry.record(&target.outcome(Done::Deferred));
    }

    assert_eq!(
        settle(&mut registry, &fx),
        Planned {
            removed: vec!["general/common/nested".to_string()],
            written: vec!["general/common".to_string()],
            blocked: vec![],
        }
    );
    assert_eq!(settle(&mut registry, &fx), Planned::default());
}

#[test]
fn a_look_that_could_not_see_everything_revokes_only_what_it_saw_missing() {
    if nix::unistd::geteuid().is_root() {
        // No directory is closed to root.
        return;
    }
    let fx = Fixture::new();
    let open = fx.template("tree/open/a", "");
    let hidden = fx.template("tree/closed/b", "");
    let closed = fx.root().join("templates/tree/closed");
    let mut registry = registry(&fx, &["@{root}/templates/tree/"]);
    settle(&mut registry, &fx);
    let removed = |dest: &str| Planned {
        removed: vec![dest.to_string()],
        ..Planned::default()
    };

    std::fs::remove_file(open).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    look(&mut registry, &fx, "templates/tree");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(settle(&mut registry, &fx), removed("open/a"));

    std::fs::remove_file(hidden).unwrap();
    look(&mut registry, &fx, "templates/tree");
    assert_eq!(settle(&mut registry, &fx), removed("closed/b"));
}
