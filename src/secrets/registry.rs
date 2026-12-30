//! Tracks which source owns each output file.
//!
//! The registry compares the configured routes, the source files found on
//! disk and the outputs already written, and plans the writes and removals
//! that bring the outputs up to date. It never touches the disk itself.

use crate::path::{AbsolutePath, CanonicalPath, PhysicalPath};
use crate::secrets::SecretError;
use crate::secrets::route::{Claim, Input, Placement, RouteTable};
use crate::source::Survey;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Published {
    Materialized,
    Passthrough,
}

/// What is still to be done about a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owed {
    Nothing,
    /// A write, by the next plan.
    Write,
    /// The last write failed, or published its source unresolved. It is
    /// written again when its source changes or a further attempt is made,
    /// and not by every plan in between.
    Retry,
}

#[derive(Debug)]
struct Owner {
    placement: Placement,
    /// The last confirmed write. Older than the source if a later write
    /// failed.
    published: Option<Published>,
    owed: Owed,
}

#[derive(Debug, Default)]
struct Output {
    owner: Option<Owner>,
    /// A file published by a claim that lost the place, still to be removed.
    leftover: Option<Placement>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Removal {
    pub(super) placement: Placement,
    /// The directory that stays when the removal leaves it empty.
    pub(super) keep: AbsolutePath,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Materialization {
    pub(super) placement: Placement,
    /// Removals that have to succeed first, because their file is in the
    /// way of this destination.
    pub(super) after: Vec<PhysicalPath>,
}

/// What keeps a claim from its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Blocker {
    Claim(Input),
    /// A directory binding, by the directory it reads. Its destination has
    /// to stay a directory even while nothing is beneath it.
    Tree(CanonicalPath),
}

/// Where the blocker's destination lies, seen from the blocked claim's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Relation {
    Same,
    /// The blocker's file is where the blocked claim needs a directory.
    Above,
    /// The blocker needs a directory where the blocked claim's file would be.
    Below,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Conflict {
    pub(super) blocked: Claim,
    pub(super) dest: AbsolutePath,
    pub(super) blocker: Blocker,
    pub(super) relation: Relation,
}

impl From<Conflict> for SecretError {
    fn from(conflict: Conflict) -> Self {
        let blocked = conflict.blocked.input.to_string();
        let blocker = match conflict.blocker {
            Blocker::Claim(input) => input.to_string(),
            Blocker::Tree(source) => source.display().to_string(),
        };
        match conflict.relation {
            Relation::Same => Self::Collision {
                first: blocker,
                second: blocked,
                dst: conflict.dest.into_inner(),
            },
            Relation::Above => Self::StructureConflict {
                file: blocker,
                directory: blocked,
            },
            Relation::Below => Self::StructureConflict {
                file: blocked,
                directory: blocker,
            },
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct ChangeSet {
    /// Carried out first.
    pub(super) removals: Vec<Removal>,
    /// Every destination that takes the same snapshot, by input.
    pub(super) materializations: BTreeMap<Input, Vec<Materialization>>,
    /// Claims that became blocked since the last plan.
    pub(super) conflicts: Vec<Conflict>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Done {
    Removed,
    RemovalFailed,
    Published(Published),
    Failed,
    /// Not attempted, because a removal it waits for failed.
    Deferred,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Outcome {
    pub(super) placement: Placement,
    pub(super) done: Done,
}

impl Removal {
    pub(super) fn outcome(self, done: Done) -> Outcome {
        Outcome {
            placement: self.placement,
            done,
        }
    }
}

impl Materialization {
    pub(super) fn outcome(self, done: Done) -> Outcome {
        Outcome {
            placement: self.placement,
            done,
        }
    }
}

/// Every placement asked for, by the place it would be written.
type Claims = BTreeMap<PhysicalPath, Vec<Placement>>;

#[derive(Debug)]
pub(super) struct Registry {
    routes: RouteTable,
    observed: BTreeSet<CanonicalPath>,
    outputs: BTreeMap<PhysicalPath, Output>,
    /// The destination of every tree route, with the directory it reads.
    directories: BTreeMap<PhysicalPath, CanonicalPath>,
    /// The claims the last plan left unpublished.
    blocked: BTreeSet<Claim>,
}

impl Registry {
    pub(super) fn new(routes: RouteTable) -> Self {
        let directories = routes
            .directories()
            .map(|(place, source)| (place.clone(), source.clone()))
            .collect();
        Self {
            routes,
            observed: BTreeSet::new(),
            outputs: BTreeMap::new(),
            directories,
            blocked: BTreeSet::new(),
        }
    }

    pub(super) fn routes(&self) -> &RouteTable {
        &self.routes
    }

    /// Takes in what a look at the disk found. Sources the survey found
    /// missing are forgotten, and every file it found is due to be written
    /// again. What the survey could not see stays as it was.
    pub(super) fn observe(&mut self, survey: &Survey) {
        self.observed.retain(|known| !survey.rules_out(known));

        for file in survey.files() {
            let placements = self.routes.select(file);
            if placements.is_empty() {
                continue;
            }
            for placement in placements {
                let owner = self
                    .outputs
                    .get_mut(placement.dest.place())
                    .and_then(|output| output.owner.as_mut())
                    .filter(|owner| owner.placement == placement);
                if let Some(owner) = owner {
                    owner.owed = Owed::Write;
                }
            }
            self.observed.insert(file.clone());
        }
    }

    pub(super) fn claimed(&self) -> impl Iterator<Item = PhysicalPath> {
        self.claims().into_keys()
    }

    /// The claims that could not publish if a plan were made now.
    pub(super) fn conflicts(&self) -> Vec<Conflict> {
        self.judge(&self.claims()).1
    }

    /// The files a removal has not managed to delete yet.
    pub(super) fn leftovers(&self) -> impl Iterator<Item = AbsolutePath> + '_ {
        self.outputs
            .values()
            .filter_map(|output| output.leftover.as_ref())
            .map(|leftover| leftover.dest.path())
    }

    /// The destinations whose last write failed, or published its source
    /// unresolved.
    pub(super) fn unsettled(&self) -> impl Iterator<Item = AbsolutePath> + '_ {
        self.owners()
            .filter(|owner| owner.owed == Owed::Retry)
            .map(|owner| owner.placement.dest.path())
    }

    /// Marks every owned destination to be written again.
    pub(super) fn renew(&mut self) {
        self.owners_mut().for_each(|owner| owner.owed = Owed::Write);
    }

    /// Marks every unsettled destination to be written again.
    pub(super) fn retry(&mut self) {
        self.owners_mut()
            .filter(|owner| owner.owed == Owed::Retry)
            .for_each(|owner| owner.owed = Owed::Write);
    }

    fn owners(&self) -> impl Iterator<Item = &Owner> {
        self.outputs
            .values()
            .filter_map(|output| output.owner.as_ref())
    }

    fn owners_mut(&mut self) -> impl Iterator<Item = &mut Owner> {
        self.outputs
            .values_mut()
            .filter_map(|output| output.owner.as_mut())
    }

    /// Settles who owns what and returns the operations that follow.
    pub(super) fn plan(&mut self) -> ChangeSet {
        let claims = self.claims();
        self.revoke(&claims);

        let (granted, conflicts) = self.judge(&claims);
        for placement in granted {
            let output = self.outputs.entry(placement.dest.place().clone());
            output.or_default().owner = Some(Owner {
                placement,
                published: None,
                owed: Owed::Write,
            });
        }
        self.outputs
            .retain(|_, output| output.owner.is_some() || output.leftover.is_some());

        let blocked: BTreeSet<Claim> = conflicts
            .iter()
            .map(|conflict| conflict.blocked.clone())
            .collect();
        let conflicts = conflicts
            .into_iter()
            .filter(|conflict| !self.blocked.contains(&conflict.blocked))
            .collect();
        self.blocked = blocked;

        ChangeSet {
            removals: self.removals(),
            materializations: self.materializations(),
            conflicts,
        }
    }

    /// An outcome for a claim that no longer holds its place changes nothing.
    pub(super) fn record(&mut self, outcome: &Outcome) {
        let Placement { claim, dest } = &outcome.placement;
        let Some(output) = self.outputs.get_mut(dest.place()) else {
            return;
        };
        let owner = output
            .owner
            .as_mut()
            .filter(|owner| owner.placement.claim == *claim);

        match (outcome.done, owner) {
            (Done::Published(how), Some(owner)) => {
                owner.published = Some(how);
                owner.owed = match how {
                    Published::Materialized => Owed::Nothing,
                    Published::Passthrough => Owed::Retry,
                };
                // The write replaced whatever was there.
                output.leftover = None;
            }
            (Done::Failed, Some(owner)) => owner.owed = Owed::Retry,
            (Done::Removed, _) => {
                output.leftover.take_if(|leftover| leftover.claim == *claim);
                if output.owner.is_none() && output.leftover.is_none() {
                    self.outputs.remove(dest.place());
                }
            }
            (Done::Published(_) | Done::Failed, None)
            | (Done::RemovalFailed | Done::Deferred, _) => {}
        }
    }

    fn claims(&self) -> Claims {
        let observed = self
            .observed
            .iter()
            .flat_map(|source| self.routes.select(source));

        let mut claims = Claims::new();
        for placement in self.routes.standing().chain(observed) {
            claims
                .entry(placement.dest.place().clone())
                .or_default()
                .push(placement);
        }
        claims
    }

    /// Takes the place away from every owner that no longer claims it.
    /// What such an owner published becomes a leftover.
    fn revoke(&mut self, claims: &Claims) {
        for (place, output) in &mut self.outputs {
            let claimed = |placement: &Placement| {
                claims
                    .get(place)
                    .is_some_and(|asked| asked.contains(placement))
            };
            if let Some(owner) = output.owner.take_if(|owner| !claimed(&owner.placement))
                && owner.published.is_some()
            {
                output.leftover = Some(owner.placement);
            }
        }
    }

    /// Decides which claims without a place get one. A claim gets its
    /// place only when nothing else wants that place or any path through
    /// or beneath it. Owners are not judged again: they stay.
    fn judge(&self, claims: &Claims) -> (Vec<Placement>, Vec<Conflict>) {
        let mut granted = Vec::new();
        let mut conflicts = Vec::new();

        for (place, asked) in claims {
            let owner = self.owner(place.as_path());
            for placement in asked.iter().filter(|asked| owner != Some(*asked)) {
                match self.blocker(claims, placement) {
                    Some((blocker, relation)) => conflicts.push(Conflict {
                        blocked: placement.claim.clone(),
                        dest: placement.dest.path(),
                        blocker,
                        relation,
                    }),
                    None => granted.push(placement.clone()),
                }
            }
        }
        (granted, conflicts)
    }

    fn owner(&self, place: &Path) -> Option<&Placement> {
        self.outputs
            .get(place)
            .and_then(|output| output.owner.as_ref())
            .map(|owner| &owner.placement)
    }

    fn blocker(&self, claims: &Claims, placement: &Placement) -> Option<(Blocker, Relation)> {
        let place = placement.dest.place();
        let claimant = |other: &Placement| Blocker::Claim(other.claim.input.clone());
        // Whoever is at a place: the owner, or failing that any claim other
        // than the one being judged.
        let occupant = |at: &Path| {
            let other = || {
                claims
                    .get(at)
                    .and_then(|asked| asked.iter().find(|other| *other != placement))
            };
            self.owner(at).or_else(other).map(claimant)
        };

        if let Some(blocker) = occupant(place.as_path()) {
            return Some((blocker, Relation::Same));
        }
        if let Some(blocker) = place.as_path().ancestors().skip(1).find_map(occupant) {
            return Some((blocker, Relation::Above));
        }

        let filled = || {
            self.directories
                .get(place.as_path())
                .or_else(|| beneath(&self.directories, place))
                .map(|source| Blocker::Tree(source.clone()))
        };
        let claimed = || {
            beneath(claims, place)
                .and_then(|asked| asked.first())
                .map(claimant)
        };
        claimed()
            .or_else(filled)
            .map(|blocker| (blocker, Relation::Below))
    }

    fn removals(&self) -> Vec<Removal> {
        self.outputs
            .values()
            .filter_map(|output| output.leftover.as_ref())
            .map(|leftover| Removal {
                placement: leftover.clone(),
                keep: self.routes.keep(&leftover.dest),
            })
            .collect()
    }

    fn materializations(&self) -> BTreeMap<Input, Vec<Materialization>> {
        let leftovers: Vec<&PhysicalPath> = self
            .outputs
            .iter()
            .filter(|(_, output)| output.leftover.is_some())
            .map(|(place, _)| place)
            .collect();

        let mut by_input: BTreeMap<Input, Vec<Materialization>> = BTreeMap::new();
        for (place, output) in &self.outputs {
            let due = |owner: &&Owner| owner.owed == Owed::Write;
            let Some(owner) = output.owner.as_ref().filter(due) else {
                continue;
            };
            let after = leftovers
                .iter()
                .filter(|leftover| leftover.contains(place) || place.contains(leftover))
                .map(|leftover| (*leftover).clone())
                .collect();
            by_input
                .entry(owner.placement.claim.input.clone())
                .or_default()
                .push(Materialization {
                    placement: owner.placement.clone(),
                    after,
                });
        }
        by_input
    }
}

/// The first entry strictly beneath `place`. Paths order by component, so
/// everything beneath a path follows it directly.
fn beneath<'a, V>(map: &'a BTreeMap<PhysicalPath, V>, place: &PhysicalPath) -> Option<&'a V> {
    map.range::<Path, _>((Bound::Excluded(place.as_path()), Bound::Unbounded))
        .next()
        .filter(|(next, _)| place.contains(next))
        .map(|(_, value)| value)
}

#[cfg(test)]
mod tests;
