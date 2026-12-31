//! Turns each configured binding into a route: the source it reads and the
//! destination it writes.
//!
//! Routes are built once, with the plan, and do not change after that.

use crate::binding::{Binding, DestKind, DestPath, FileDest, FileSecret, Source};
use crate::path::{
    AbsolutePath, CanonicalPath, ConfinedDir, ConfinedFile, LookupError, PhysicalPath, RelPath,
};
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

/// The file a claim publishes. Two destinations are the same file exactly
/// when their places are equal, however their paths are written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Destination {
    confined: ConfinedFile,
    place: PhysicalPath,
}

impl Destination {
    fn new(confined: ConfinedFile) -> Result<Self, LookupError> {
        let place = confined.root().physical()?.join(confined.relative());
        Ok(Self { confined, place })
    }

    pub(super) fn place(&self) -> &PhysicalPath {
        &self.place
    }

    /// The path as the configuration defines it.
    pub(super) fn path(&self) -> AbsolutePath {
        self.confined.path()
    }

    pub(super) fn confined(&self) -> &ConfinedFile {
        &self.confined
    }
}

/// The directory a tree route fills.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Directory {
    confined: ConfinedDir,
    place: PhysicalPath,
}

impl Directory {
    fn new(confined: ConfinedDir) -> Result<Self, LookupError> {
        let root = confined.root().physical()?;
        let place = match confined.relative() {
            Some(relative) => root.join(relative),
            None => root,
        };
        Ok(Self { confined, place })
    }

    /// Where the file at `relative` in the source directory goes.
    fn file(&self, relative: &RelPath) -> Destination {
        Destination {
            confined: self.confined.file(relative),
            place: self.place.join(relative),
        }
    }

    pub(super) fn place(&self) -> &PhysicalPath {
        &self.place
    }
}

/// The output root, which confines every destination that leads into it.
struct OutputRoot<'a>(&'a AbsolutePath);

impl OutputRoot<'_> {
    fn file(&self, dest: &FileDest) -> Result<ConfinedFile, SecretError> {
        Ok(match self.entered(dest)? {
            Some(relative) => ConfinedFile::beneath(self.0.clone(), relative),
            None => dest.as_file(self.0)?,
        })
    }

    fn dir(&self, dest: &FileDest) -> Result<ConfinedDir, LookupError> {
        Ok(match self.entered(dest)? {
            Some(relative) => ConfinedDir::beneath(self.0.clone(), relative),
            None => dest.as_dir(self.0),
        })
    }

    /// The part of `dest` beneath the root, when `dest` is written through
    /// another path that leads to the root on disk. Left as written, such
    /// a destination would trust every link between the root and itself.
    ///
    /// The outermost ancestor that is the root decides, and nothing beneath
    /// it is looked up, since nothing beneath the root is trusted.
    fn entered(&self, dest: &FileDest) -> Result<Option<RelPath>, LookupError> {
        let DestPath::Absolute(path) = dest.path() else {
            return Ok(None);
        };
        if path.relative_to(self.0).is_some() {
            return Ok(None);
        }
        let root = self.0.physical()?;
        let ancestors: Vec<&Path> = path.ancestors().skip(1).collect();
        for ancestor in ancestors.into_iter().rev() {
            let ancestor = AbsolutePath::new(ancestor);
            if ancestor.physical()? == root {
                return Ok(path.relative_to(&ancestor));
            }
        }
        Ok(None)
    }
}

#[derive(Debug)]
pub(super) enum Route {
    Inline {
        input: Inline,
        dest: Destination,
    },
    File {
        source: CanonicalPath,
        dest: Destination,
    },
    /// Every regular file beneath `source`, at the same relative path in
    /// `dest`.
    Tree {
        source: CanonicalPath,
        dest: Directory,
    },
}

impl Route {
    fn inline(route: RouteId, text: &str, dest: ConfinedFile) -> Result<Self, LookupError> {
        Ok(Self::Inline {
            input: Inline {
                route,
                text: Arc::from(text),
            },
            dest: Destination::new(dest)?,
        })
    }

    fn file(file: ResolvedFile, dest: ConfinedFile) -> Result<Self, LookupError> {
        Ok(Self::File {
            source: file.into_path(),
            dest: Destination::new(dest)?,
        })
    }

    /// The file it writes or the directory it fills.
    fn place(&self) -> &PhysicalPath {
        match self {
            Self::Inline { dest, .. } | Self::File { dest, .. } => dest.place(),
            Self::Tree { dest, .. } => dest.place(),
        }
    }

    /// Whether both routes publish the same content at the same place.
    fn repeats(&self, other: &Self) -> bool {
        let same_content = match (self, other) {
            (Self::Inline { input, .. }, Self::Inline { input: other, .. }) => {
                input.text == other.text
            }
            (Self::File { source, .. }, Self::File { source: other, .. })
            | (Self::Tree { source, .. }, Self::Tree { source: other, .. }) => source == other,
            _ => false,
        };
        same_content && self.place() == other.place()
    }
}

/// Each inline binding is an input of its own, whatever its text, so the
/// route identifies it. The text can hold secret material, so it never
/// reaches debug output.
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
pub(super) struct RouteTable(BTreeMap<RouteId, Route>);

impl RouteTable {
    /// A binding that repeats an earlier one adds nothing, which can only be
    /// told once both destinations are settled.
    pub(super) fn lower(secrets: &[FileSecret], out: &AbsolutePath) -> Result<Self, SecretError> {
        let out = OutputRoot(out);
        let mut routes: BTreeMap<RouteId, Route> = BTreeMap::new();

        for (position, secret) in secrets.iter().enumerate() {
            let id = RouteId(position);
            let route = match secret.binding() {
                Binding::Bound {
                    dst,
                    src: Source::Inline(template),
                } => Route::inline(id, template, out.file(dst)?)?,
                Binding::Bound {
                    dst,
                    src: Source::Disk(path),
                } => match ResolvedSource::find(path)? {
                    ResolvedSource::Directory(dir) => Route::Tree {
                        source: dir.into_path(),
                        dest: Directory::new(out.dir(dst)?)?,
                    },
                    ResolvedSource::File(file) => {
                        let dest = match dst.kind() {
                            DestKind::File => out.file(dst)?,
                            DestKind::Dir => named_in(&out.dir(dst)?, &file)?,
                        };
                        Route::file(file, dest)?
                    }
                },
                Binding::Anonymous(path) => {
                    let root = ConfinedDir::new(out.0.clone());
                    match ResolvedSource::find(path)? {
                        ResolvedSource::Directory(dir) => Route::Tree {
                            source: dir.into_path(),
                            dest: Directory::new(root)?,
                        },
                        ResolvedSource::File(file) => {
                            let dest = named_in(&root, &file)?;
                            Route::file(file, dest)?
                        }
                    }
                }
            };
            if !routes.values().any(|earlier| route.repeats(earlier)) {
                routes.insert(id, route);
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
            .filter_map(|route| match route {
                Route::File { source, .. } | Route::Tree { source, .. } => Some(source),
                Route::Inline { .. } => None,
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
        let read = self.iter().any(|route| match route {
            Route::File { source, .. } => source.as_path() == changed.as_path(),
            Route::Tree { source, .. } => changed.starts_with(source),
            Route::Inline { .. } => false,
        });

        let mut affected = beneath;
        if read {
            affected.push(changed);
        }
        affected
    }

    /// The claims that hold whatever is on disk: one per inline binding.
    pub(super) fn standing(&self) -> impl Iterator<Item = Placement> {
        self.iter().filter_map(|route| match route {
            Route::Inline { input, dest } => Some(Placement {
                claim: Claim {
                    route: input.route,
                    input: Input::Inline(input.clone()),
                },
                dest: dest.clone(),
            }),
            Route::File { .. } | Route::Tree { .. } => None,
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
            .filter_map(|(id, route)| match route {
                Route::File { source: file, dest } if file == source => {
                    Some(placed(id, dest.clone()))
                }
                _ => None,
            })
            .collect();
        if !exact.is_empty() {
            return exact;
        }

        let holding: Vec<_> = self
            .identified()
            .filter_map(|(id, route)| match route {
                Route::Tree { source: root, dest } => source
                    .strip_prefix(root)
                    .ok()
                    .and_then(|relative| RelPath::try_from(relative).ok())
                    .map(|relative| (id, dest, root, relative)),
                Route::Inline { .. } | Route::File { .. } => None,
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
            .map(|(id, dest, _, relative)| placed(id, dest.file(&relative)))
            .collect()
    }

    /// The directory that outlives the file at `dest`: the nearest
    /// directory above it that a tree route fills, or failing that its
    /// root.
    pub(super) fn keep(&self, dest: &Destination) -> AbsolutePath {
        let root = dest.confined.root();
        dest.place
            .as_path()
            .ancestors()
            .zip(dest.confined.relative().as_path().ancestors())
            .skip(1)
            .find(|(place, _)| {
                self.directories()
                    .any(|(filled, _)| filled.as_path() == *place)
            })
            .map_or_else(|| root.clone(), |(_, relative)| root.join(relative))
    }

    /// The directory every tree route fills, with the directory it reads.
    pub(super) fn directories(&self) -> impl Iterator<Item = (&PhysicalPath, &CanonicalPath)> {
        self.iter().filter_map(|route| match route {
            Route::Tree { source, dest } => Some((dest.place(), source)),
            Route::Inline { .. } | Route::File { .. } => None,
        })
    }
}

/// `file` inside `dir`, under the name it was configured with.
fn named_in(dir: &ConfinedDir, file: &ResolvedFile) -> Result<ConfinedFile, SecretError> {
    let name = file.name()?;
    let name: RelPath = name.parse().map_err(|_| {
        SecretError::Parse(format!("Could not derive a valid filename from {name:?}"))
    })?;
    Ok(dir.file(&name))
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

        let routes = RouteTable::lower(&secrets, &out).unwrap();

        let dests: Vec<&Path> = routes.iter().map(|route| route.place().as_path()).collect();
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
    fn the_filesystem_root_cannot_be_a_file() {
        let secrets: Vec<FileSecret> = vec!["/.=text".parse().unwrap()];

        let refused = RouteTable::lower(&secrets, &AbsolutePath::new("/out"));

        assert!(
            matches!(refused, Err(SecretError::Binding(_))),
            "{refused:?}"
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
            // The same file at the same place, written two more ways.
            format!("key.pem=@{file}"),
            format!("/out/key.pem=@{link}"),
            format!("elsewhere=@{file}"),
            "elsewhere=text".to_string(),
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();

        let routes = RouteTable::lower(&secrets, &AbsolutePath::new("/out")).unwrap();

        let kept: Vec<(usize, &Path)> = routes
            .identified()
            .map(|(id, route)| (id.0, route.place().as_path()))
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
