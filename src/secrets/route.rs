//! Turns each configured binding into a route: the source it reads and the
//! destination it writes.
//!
//! Routes are built once, with the plan, and do not change after that.

use crate::binding::{Binding, DestKind, FileSecret, Source};
use crate::path::{AbsolutePath, CanonicalPath, ConfinedPath, LookupError, PhysicalPath};
use crate::secrets::SecretError;
use crate::source::{ResolvedFile, ResolvedSource};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::Arc;

/// The position of a binding in the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct RouteId(usize);

/// Two destinations are the same file exactly when their places are equal,
/// however their paths are spelled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Destination {
    confined: ConfinedPath,
    place: PhysicalPath,
}

impl Destination {
    pub(super) fn new(confined: ConfinedPath) -> Result<Self, LookupError> {
        let place = confined.root().physical()?.join(confined.relative());
        Ok(Self { confined, place })
    }

    fn child(&self, relative: &Path) -> Option<Self> {
        Some(Self {
            confined: self.confined.join(relative)?,
            place: self.place.join(relative),
        })
    }

    pub(super) fn place(&self) -> &PhysicalPath {
        &self.place
    }

    /// The path as the configuration defines it.
    pub(super) fn path(&self) -> &AbsolutePath {
        self.confined.path()
    }

    pub(super) fn confined(&self) -> &ConfinedPath {
        &self.confined
    }
}

#[derive(PartialEq, Eq)]
pub(super) enum Origin {
    Inline(Arc<str>),
    File(CanonicalPath),
    /// Every regular file beneath a directory.
    Tree(CanonicalPath),
}

/// Inline text can hold secret material, so it never reaches debug output.
impl fmt::Debug for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inline(_) => f.write_str("Inline(<redacted>)"),
            Self::File(path) => f.debug_tuple("File").field(path).finish(),
            Self::Tree(path) => f.debug_tuple("Tree").field(path).finish(),
        }
    }
}

#[derive(Debug)]
pub(super) struct Route {
    origin: Origin,
    /// The file an inline or file route writes, or the directory a tree
    /// route fills.
    dest: Destination,
}

impl Route {
    pub(super) fn origin(&self) -> &Origin {
        &self.origin
    }

    pub(super) fn dest(&self) -> &Destination {
        &self.dest
    }

    /// Whether both routes publish the same content at the same place.
    fn repeats(&self, other: &Self) -> bool {
        self.origin == other.origin && self.dest.place == other.dest.place
    }
}

/// Each inline binding is an input of its own, whatever its text, so the
/// route identifies it.
#[derive(Clone)]
pub(super) struct Inline {
    route: RouteId,
    text: Arc<str>,
}

impl Inline {
    pub(super) fn text(&self) -> &Arc<str> {
        &self.text
    }
}

impl PartialEq for Inline {
    fn eq(&self, other: &Self) -> bool {
        self.route == other.route
    }
}

impl Eq for Inline {}

impl Ord for Inline {
    fn cmp(&self, other: &Self) -> Ordering {
        self.route.cmp(&other.route)
    }
}

impl PartialOrd for Inline {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Debug for Inline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Inline").field(&self.route).finish()
    }
}

/// The content a claim publishes. Claims with the same input publish the
/// same snapshot.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Input {
    Inline(Inline),
    Disk(CanonicalPath),
}

impl fmt::Display for Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inline(inline) => write!(f, "inline binding {}", inline.route.0 + 1),
            Self::Disk(path) => path.display().fmt(f),
        }
    }
}

/// One route's wish to publish one input. Its destination follows from the
/// two, so the pair identifies the claim.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Claim {
    pub(super) route: RouteId,
    pub(super) input: Input,
}

/// A claim and the destination its file goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Placement {
    pub(super) claim: Claim,
    pub(super) dest: Destination,
}

/// The distinct routes of a configuration, each under the position of the
/// first binding that asked for it.
#[derive(Debug)]
pub(super) struct Routes(BTreeMap<RouteId, Route>);

impl Routes {
    /// A binding that repeats an earlier one adds nothing, which can only be
    /// told once both destinations are settled.
    pub(super) fn lower(secrets: &[FileSecret], out: &AbsolutePath) -> Result<Self, SecretError> {
        let root = || ConfinedPath::root_dir(out.clone());
        let mut routes: BTreeMap<RouteId, Route> = BTreeMap::new();

        for (position, secret) in secrets.iter().enumerate() {
            let (origin, dest) = match secret.binding() {
                Binding::Bound {
                    dst,
                    src: Source::Inline(template),
                } => (
                    Origin::Inline(Arc::from(template.as_str())),
                    dst.as_file(out),
                ),
                Binding::Bound {
                    dst,
                    src: Source::Disk(path),
                } => match ResolvedSource::find(path)? {
                    ResolvedSource::Directory(dir) => {
                        (Origin::Tree(dir.into_path()), dst.as_dir(out))
                    }
                    ResolvedSource::File(file) => {
                        let dest = match dst.kind() {
                            DestKind::File => dst.as_file(out),
                            DestKind::Dir => named_in(&dst.as_dir(out), &file)?,
                        };
                        (Origin::File(file.into_path()), dest)
                    }
                },
                Binding::Anonymous(path) => match ResolvedSource::find(path)? {
                    ResolvedSource::Directory(dir) => (Origin::Tree(dir.into_path()), root()),
                    ResolvedSource::File(file) => {
                        let dest = named_in(&root(), &file)?;
                        (Origin::File(file.into_path()), dest)
                    }
                },
            };
            let route = Route {
                origin,
                dest: Destination::new(dest)?,
            };
            if !routes.values().any(|earlier| route.repeats(earlier)) {
                routes.insert(RouteId(position), route);
            }
        }
        Ok(Self(routes))
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Route> {
        self.0.values()
    }

    fn identified(&self) -> impl Iterator<Item = (RouteId, &Route)> {
        self.0.iter().map(|(id, route)| (*id, route))
    }

    pub(super) fn sources(&self) -> BTreeSet<&CanonicalPath> {
        self.iter()
            .filter_map(|route| match &route.origin {
                Origin::File(source) | Origin::Tree(source) => Some(source),
                Origin::Inline(_) => None,
            })
            .collect()
    }

    /// Where to look after `changed` was touched: the path itself when a
    /// route reads it, and every source that lies beneath it. Anything else
    /// on disk is none of the routes' business.
    pub(super) fn affected_by(&self, changed: AbsolutePath) -> Vec<AbsolutePath> {
        let beneath: Vec<AbsolutePath> = self
            .sources()
            .into_iter()
            .filter(|source| source.as_path() != changed.as_path() && source.starts_with(&changed))
            .map(|source| source.clone().into())
            .collect();
        let read = self.iter().any(|route| match &route.origin {
            Origin::File(source) => source.as_path() == changed.as_path(),
            Origin::Tree(source) => changed.starts_with(source),
            Origin::Inline(_) => false,
        });

        let mut affected = beneath;
        if read {
            affected.push(changed);
        }
        affected
    }

    /// The claims that hold whatever is on disk: one per inline binding.
    pub(super) fn standing(&self) -> impl Iterator<Item = Placement> {
        self.identified()
            .filter_map(|(id, route)| match &route.origin {
                Origin::Inline(text) => {
                    let input = Input::Inline(Inline {
                        route: id,
                        text: text.clone(),
                    });
                    Some(Placement {
                        claim: Claim { route: id, input },
                        dest: route.dest.clone(),
                    })
                }
                Origin::File(_) | Origin::Tree(_) => None,
            })
    }

    /// A route that names the file itself beats every directory route. Among
    /// directory routes only the deepest directory that holds the file counts.
    pub(super) fn select(&self, source: &CanonicalPath) -> Vec<Placement> {
        let placed = |route, dest| Placement {
            claim: Claim {
                route,
                input: Input::Disk(source.clone()),
            },
            dest,
        };

        let exact: Vec<_> = self
            .identified()
            .filter(|(_, route)| matches!(&route.origin, Origin::File(file) if file == source))
            .map(|(id, route)| placed(id, route.dest.clone()))
            .collect();
        if !exact.is_empty() {
            return exact;
        }

        let holding: Vec<_> = self
            .identified()
            .filter_map(|(id, route)| match &route.origin {
                Origin::Tree(root) => source
                    .strip_prefix(root)
                    .ok()
                    .filter(|relative| !relative.as_os_str().is_empty())
                    .map(|relative| (id, route, root, relative)),
                Origin::Inline(_) | Origin::File(_) => None,
            })
            .collect();
        let Some(deepest) = holding
            .iter()
            .map(|(_, _, root, _)| root.as_os_str().len())
            .max()
        else {
            return Vec::new();
        };

        holding
            .into_iter()
            .filter(|(_, _, root, _)| root.as_os_str().len() == deepest)
            .filter_map(|(id, route, _, relative)| {
                route.dest.child(relative).map(|dest| placed(id, dest))
            })
            .collect()
    }

    /// The directory that outlives an output of `route`. A tree route keeps
    /// the directory it fills. A single file keeps only its root, or the
    /// nearest directory above it that a tree route fills.
    pub(super) fn keep(&self, route: RouteId) -> AbsolutePath {
        // Ids are only ever handed out by this collection, for its own
        // routes.
        let route = &self.0[&route];
        let dest = &route.dest;
        if matches!(route.origin, Origin::Tree(_)) {
            return dest.path().clone();
        }

        let root = dest.confined.root();
        dest.place
            .as_path()
            .ancestors()
            .zip(dest.confined.relative().ancestors())
            .skip(1)
            .find(|(place, _)| {
                self.directories()
                    .any(|(filled, _)| filled.as_path() == *place)
            })
            .map_or_else(|| root.clone(), |(_, relative)| root.join(relative))
    }

    /// The directory every tree route fills, with the directory it reads.
    pub(super) fn directories(&self) -> impl Iterator<Item = (&PhysicalPath, &CanonicalPath)> {
        self.iter().filter_map(|route| match &route.origin {
            Origin::Tree(source) => Some((&route.dest.place, source)),
            Origin::Inline(_) | Origin::File(_) => None,
        })
    }
}

/// `file` inside `dir`, under the name it was configured with.
fn named_in(dir: &ConfinedPath, file: &ResolvedFile) -> Result<ConfinedPath, SecretError> {
    let name = file.name()?;
    dir.join(Path::new(name)).ok_or_else(|| {
        SecretError::Parse(format!("Could not derive a valid filename from {name:?}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowering_settles_every_destination() {
        let tmp = tempfile::tempdir().unwrap();
        for name in ["key_a.pem", "key_b.pem", "key_c.pem"] {
            std::fs::write(tmp.path().join(name), "content").unwrap();
        }
        let dir_a = tmp.path().join("templates_a");
        let dir_b = tmp.path().join("templates_b");
        std::fs::create_dir(&dir_a).unwrap();
        std::fs::create_dir(&dir_b).unwrap();

        let out = AbsolutePath::new("/out");
        let secrets: Vec<FileSecret> = [
            "db/db_pass={{ bao://x }}".to_string(),
            // A file into a directory keeps its name.
            format!("app/=@{}", tmp.path().join("key_a.pem").display()),
            format!("/exact/key=@{}", tmp.path().join("key_b.pem").display()),
            format!("mapped/=@{}/", dir_a.display()),
            // An anonymous file derives its name.
            format!("@{}", tmp.path().join("key_c.pem").display()),
            format!("@{}/", dir_b.display()),
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();

        let routes = Routes::lower(&secrets, &out).unwrap();

        let dests: Vec<&Path> = routes
            .iter()
            .map(|route| route.dest().place().as_path())
            .collect();
        assert_eq!(
            dests,
            [
                "/out/db/db_pass",
                "/out/app/key_a.pem",
                "/exact/key",
                "/out/mapped",
                "/out/key_c.pem",
                "/out",
            ]
            .map(Path::new)
        );
    }

    #[test]
    fn a_repeated_binding_counts_once_and_keeps_its_first_position() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("key.pem");
        std::fs::write(&file, "content").unwrap();
        let link = tmp.path().join("link.pem");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let (file, link) = (file.display(), link.display());

        let secrets: Vec<FileSecret> = [
            "inline=text".to_string(),
            format!("@{file}"),
            "inline=text".to_string(),
            // The same file at the same place, spelled two more ways.
            format!("key.pem=@{file}"),
            format!("/out/key.pem=@{link}"),
            format!("elsewhere=@{file}"),
            "elsewhere=text".to_string(),
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();

        let routes = Routes::lower(&secrets, &AbsolutePath::new("/out")).unwrap();

        let kept: Vec<(usize, &Path)> = routes
            .identified()
            .map(|(id, route)| (id.0, route.dest().place().as_path()))
            .collect();
        assert_eq!(
            kept,
            [
                (0, "/out/inline"),
                (1, "/out/key.pem"),
                (5, "/out/elsewhere"),
                (6, "/out/elsewhere"),
            ]
            .map(|(position, place)| (position, Path::new(place)))
        );
    }
}
