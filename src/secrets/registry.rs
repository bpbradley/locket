//! Tracks which source owns each output file.
//!
//! The registry compares the configured routes, the source files found on
//! disk and the outputs already written, and plans the writes and removals
//! that bring the outputs up to date. It never touches the disk itself.

use crate::path::{AbsolutePath, CanonicalPath, ConfinedPath, PhysicalPath};
use crate::secrets::SecretError;
use crate::secrets::route::{Claim, Input, Routes};
use crate::source::Survey;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Published {
    Materialized,
    Passthrough,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Holder {
    claim: Claim,
    dest: ConfinedPath,
}

#[derive(Debug)]
struct Owner {
    holder: Holder,
    /// The last confirmed write. Older than the source if a later write
    /// failed.
    published: Option<Published>,
    /// Whether the destination has to be written again.
    due: bool,
}

#[derive(Debug, Default)]
struct Output {
    owner: Option<Owner>,
    /// A file published by a claim that lost the place, still to be removed.
    leftover: Option<Holder>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Removal {
    pub(super) place: PhysicalPath,
    pub(super) claim: Claim,
    pub(super) dest: ConfinedPath,
    /// The directory that stays when the removal leaves it empty.
    pub(super) keep: AbsolutePath,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Materialization {
    pub(super) place: PhysicalPath,
    pub(super) claim: Claim,
    pub(super) dest: ConfinedPath,
    /// Removals that have to succeed first, because their file is in the
    /// way of this destination.
    pub(super) after: Vec<PhysicalPath>,
}

/// Where a rival's destination lies, seen from the contender's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Relation {
    Same,
    /// The rival's file is where the contender needs a directory.
    Above,
    /// The rival needs a directory where the contender's file would be.
    Below,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Rival {
    Claim(Input),
    /// A directory binding, by the directory it reads. Its destination has
    /// to stay a directory even while nothing is beneath it.
    Tree(CanonicalPath),
    /// A file the invocation writes for another purpose.
    Reserved(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Conflict {
    pub(super) contender: Claim,
    pub(super) dest: AbsolutePath,
    pub(super) rival: Rival,
    pub(super) relation: Relation,
}

impl From<Conflict> for SecretError {
    fn from(conflict: Conflict) -> Self {
        let contender = conflict.contender.input.to_string();
        let rival = match conflict.rival {
            Rival::Claim(input) => input.to_string(),
            Rival::Tree(source) => source.display().to_string(),
            Rival::Reserved(purpose) => purpose.to_string(),
        };
        match conflict.relation {
            Relation::Same => Self::Collision {
                first: rival,
                second: contender,
                dst: conflict.dest.into_inner(),
            },
            Relation::Above => Self::StructureConflict {
                blocker: rival,
                blocked: contender,
            },
            Relation::Below => Self::StructureConflict {
                blocker: contender,
                blocked: rival,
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
    pub(super) place: PhysicalPath,
    pub(super) claim: Claim,
    pub(super) done: Done,
}

impl Removal {
    pub(super) fn outcome(self, done: Done) -> Outcome {
        Outcome {
            place: self.place,
            claim: self.claim,
            done,
        }
    }
}

impl Materialization {
    pub(super) fn outcome(self, done: Done) -> Outcome {
        Outcome {
            place: self.place,
            claim: self.claim,
            done,
        }
    }
}

type Contenders = BTreeMap<PhysicalPath, Vec<Holder>>;

#[derive(Debug)]
pub(super) struct Registry {
    routes: Routes,
    observed: BTreeSet<CanonicalPath>,
    outputs: BTreeMap<PhysicalPath, Output>,
    reserved: BTreeMap<PhysicalPath, &'static str>,
    /// The destination of every tree route, with the directory it reads.
    directories: BTreeMap<PhysicalPath, CanonicalPath>,
    /// The claims the last plan left unpublished.
    blocked: BTreeSet<Claim>,
}

impl Registry {
    pub(super) fn new(routes: Routes) -> Self {
        let directories = routes
            .directories()
            .map(|(place, source)| (place.clone(), source.clone()))
            .collect();
        Self {
            routes,
            observed: BTreeSet::new(),
            outputs: BTreeMap::new(),
            reserved: BTreeMap::new(),
            directories,
            blocked: BTreeSet::new(),
        }
    }

    pub(super) fn routes(&self) -> &Routes {
        &self.routes
    }

    /// Takes in what a look at the disk found. Sources the survey found
    /// missing are forgotten, and every file it found is due to be written
    /// again. What the survey could not see stays as it was.
    pub(super) fn observe(&mut self, survey: &Survey) {
        self.observed.retain(|known| !survey.rules_out(known));

        for file in survey.files() {
            let claims = self.routes.select(file);
            if claims.is_empty() {
                continue;
            }
            for (claim, dest) in claims {
                let owner = self
                    .outputs
                    .get_mut(dest.place())
                    .and_then(|output| output.owner.as_mut())
                    .filter(|owner| owner.holder.claim == claim);
                if let Some(owner) = owner {
                    owner.due = true;
                }
            }
            self.observed.insert(file.clone());
        }
    }

    /// Keeps `place` for a file the invocation writes for `purpose`.
    pub(super) fn reserve(&mut self, place: PhysicalPath, purpose: &'static str) {
        self.reserved.insert(place, purpose);
    }

    pub(super) fn claimed(&self) -> impl Iterator<Item = PhysicalPath> {
        self.contenders().into_keys()
    }

    /// The claims that could not publish if a plan were made now.
    pub(super) fn conflicts(&self) -> Vec<Conflict> {
        self.judge(&self.contenders()).1
    }

    /// The files a removal has not managed to delete yet.
    pub(super) fn leftovers(&self) -> impl Iterator<Item = &AbsolutePath> {
        self.outputs
            .values()
            .filter_map(|output| output.leftover.as_ref())
            .map(|leftover| leftover.dest.path())
    }

    /// Marks every owned destination to be written again.
    pub(super) fn renew(&mut self) {
        self.outputs
            .values_mut()
            .filter_map(|output| output.owner.as_mut())
            .for_each(|owner| owner.due = true);
    }

    /// Settles who owns what and returns the operations that follow.
    pub(super) fn plan(&mut self) -> ChangeSet {
        let contenders = self.contenders();
        self.revoke(&contenders);

        let (granted, conflicts) = self.judge(&contenders);
        for (place, holder) in granted {
            self.outputs.entry(place).or_default().owner = Some(Owner {
                holder,
                published: None,
                due: true,
            });
        }
        self.outputs
            .retain(|_, output| output.owner.is_some() || output.leftover.is_some());

        let blocked: BTreeSet<Claim> = conflicts
            .iter()
            .map(|conflict| conflict.contender.clone())
            .collect();
        let conflicts = conflicts
            .into_iter()
            .filter(|conflict| !self.blocked.contains(&conflict.contender))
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
        let Some(output) = self.outputs.get_mut(&outcome.place) else {
            return;
        };
        let owner = output
            .owner
            .as_mut()
            .filter(|owner| owner.holder.claim == outcome.claim);

        match (outcome.done, owner) {
            (Done::Published(how), Some(owner)) => {
                owner.published = Some(how);
                owner.due = false;
                // The write replaced whatever was there.
                output.leftover = None;
            }
            (Done::Failed, Some(owner)) => owner.due = false,
            (Done::Removed, _) => {
                output
                    .leftover
                    .take_if(|leftover| leftover.claim == outcome.claim);
                if output.owner.is_none() && output.leftover.is_none() {
                    self.outputs.remove(&outcome.place);
                }
            }
            (Done::Published(_) | Done::Failed, None)
            | (Done::RemovalFailed | Done::Deferred, _) => {}
        }
    }

    /// Every current claim, by the place it wants to write.
    fn contenders(&self) -> Contenders {
        let observed = self
            .observed
            .iter()
            .flat_map(|source| self.routes.select(source));

        let mut contenders = Contenders::new();
        for (claim, dest) in self.routes.standing().chain(observed) {
            let (dest, place) = dest.into_parts();
            contenders
                .entry(place)
                .or_default()
                .push(Holder { claim, dest });
        }
        contenders
    }

    /// Takes the place away from every owner that no longer claims it.
    /// What such an owner published becomes a leftover.
    fn revoke(&mut self, contenders: &Contenders) {
        for (place, output) in &mut self.outputs {
            let claimed = |holder: &Holder| {
                contenders
                    .get(place)
                    .is_some_and(|holders| holders.contains(holder))
            };
            if let Some(owner) = output.owner.take_if(|owner| !claimed(&owner.holder))
                && owner.published.is_some()
            {
                output.leftover = Some(owner.holder);
            }
        }
    }

    /// Decides which claims without a place get one. A claim gets its
    /// place only when nothing else wants that place or any path through
    /// or beneath it. Owners are not judged again: they stay.
    fn judge(&self, contenders: &Contenders) -> (Vec<(PhysicalPath, Holder)>, Vec<Conflict>) {
        let mut granted = Vec::new();
        let mut conflicts = Vec::new();

        for (place, holders) in contenders {
            let owner = self.owner(place.as_path());
            for holder in holders.iter().filter(|holder| owner != Some(*holder)) {
                match self.rival(contenders, place, holder) {
                    Some((rival, relation)) => conflicts.push(Conflict {
                        contender: holder.claim.clone(),
                        dest: holder.dest.path().clone(),
                        rival,
                        relation,
                    }),
                    None => granted.push((place.clone(), holder.clone())),
                }
            }
        }
        (granted, conflicts)
    }

    fn owner(&self, place: &Path) -> Option<&Holder> {
        self.outputs
            .get(place)
            .and_then(|output| output.owner.as_ref())
            .map(|owner| &owner.holder)
    }

    fn rival(
        &self,
        contenders: &Contenders,
        place: &PhysicalPath,
        holder: &Holder,
    ) -> Option<(Rival, Relation)> {
        let claimant = |holder: &Holder| Rival::Claim(holder.claim.input.clone());
        // Whoever is at a place: a reservation, the owner, or failing those
        // any claim other than the one being judged.
        let occupant = |at: &Path| {
            let reserved = self.reserved.get(at).copied().map(Rival::Reserved);
            let other = || {
                contenders
                    .get(at)
                    .and_then(|holders| holders.iter().find(|other| *other != holder))
            };
            reserved.or_else(|| self.owner(at).or_else(other).map(claimant))
        };

        if let Some(rival) = occupant(place.as_path()) {
            return Some((rival, Relation::Same));
        }
        if let Some(rival) = place.as_path().ancestors().skip(1).find_map(occupant) {
            return Some((rival, Relation::Above));
        }

        let reserved = beneath(&self.reserved, place).copied().map(Rival::Reserved);
        let filled = || {
            self.directories
                .get(place.as_path())
                .or_else(|| beneath(&self.directories, place))
                .map(|source| Rival::Tree(source.clone()))
        };
        let claimed = || {
            beneath(contenders, place)
                .and_then(|holders| holders.first())
                .map(claimant)
        };
        reserved
            .or_else(claimed)
            .or_else(filled)
            .map(|rival| (rival, Relation::Below))
    }

    fn removals(&self) -> Vec<Removal> {
        self.outputs
            .iter()
            .filter_map(|(place, output)| {
                let leftover = output.leftover.as_ref()?;
                Some(Removal {
                    place: place.clone(),
                    claim: leftover.claim.clone(),
                    dest: leftover.dest.clone(),
                    keep: self.routes.keep(leftover.claim.route),
                })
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
            let Some(owner) = output.owner.as_ref().filter(|owner| owner.due) else {
                continue;
            };
            let after = leftovers
                .iter()
                .filter(|leftover| leftover.contains(place) || place.contains(leftover))
                .map(|leftover| (*leftover).clone())
                .collect();
            by_input
                .entry(owner.holder.claim.input.clone())
                .or_default()
                .push(Materialization {
                    place: place.clone(),
                    claim: owner.holder.claim.clone(),
                    dest: owner.holder.dest.clone(),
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
