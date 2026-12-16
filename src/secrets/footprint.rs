//! What an injection reads and writes, compared by physical location.
//!
//! Locket must never write over something it reads, and two bindings must
//! never write the same file. Both are decided here, on physical paths, so
//! an alias through a symbolic link cannot hide an overlap.

use crate::path::{AbsolutePath, CanonicalPath, PhysicalPath};
use crate::secrets::SecretError;
use std::collections::BTreeMap;

#[derive(Debug)]
enum Input {
    File(PhysicalPath),
    Tree(PhysicalPath),
}

#[derive(Debug, Clone, Copy)]
enum Output<'a> {
    File(&'a PhysicalPath),
    Tree(&'a PhysicalPath),
    /// The default output root, kept clear of template directories even
    /// when no binding writes to it.
    Reserved(&'a PhysicalPath),
}

impl Input {
    fn permits(&self, output: Output<'_>) -> Result<(), SecretError> {
        match (self, output) {
            (Self::Tree(src), Output::File(dst) | Output::Tree(dst) | Output::Reserved(dst)) => {
                if src.contains(dst) {
                    Err(SecretError::Loop {
                        src: src.as_path().to_path_buf(),
                        dst: dst.as_path().to_path_buf(),
                    })
                } else if dst.contains(src) {
                    Err(destructive(src, dst))
                } else {
                    Ok(())
                }
            }
            (Self::File(_), Output::Reserved(_)) => Ok(()),
            (Self::File(src), Output::File(dst)) if src == dst => Err(SecretError::Overwrite {
                input: src.as_path().to_path_buf(),
                output: dst.as_path().to_path_buf(),
            }),
            (Self::File(src), Output::File(dst) | Output::Tree(dst)) => {
                if dst.contains(src) {
                    Err(destructive(src, dst))
                } else {
                    Ok(())
                }
            }
        }
    }
}

fn destructive(src: &PhysicalPath, dst: &PhysicalPath) -> SecretError {
    SecretError::Destructive {
        src: src.as_path().to_path_buf(),
        dst: dst.as_path().to_path_buf(),
    }
}

/// The inputs and outputs recorded so far.
///
/// Every addition is checked against what is already recorded, so a
/// footprint never holds a conflicting pair.
#[derive(Debug, Default)]
pub(super) struct Footprint {
    inputs: Vec<Input>,
    trees: Vec<PhysicalPath>,
    reserved: Vec<PhysicalPath>,
    /// Every file written, with a label for what feeds it.
    files: BTreeMap<PhysicalPath, String>,
}

impl Footprint {
    fn outputs(&self) -> impl Iterator<Item = Output<'_>> {
        let files = self.files.keys().map(Output::File);
        let trees = self.trees.iter().map(Output::Tree);
        let reserved = self.reserved.iter().map(Output::Reserved);
        reserved.chain(trees).chain(files)
    }

    fn read(&mut self, input: Input) -> Result<(), SecretError> {
        self.outputs()
            .try_for_each(|output| input.permits(output))?;
        self.inputs.push(input);
        Ok(())
    }

    fn permitted(&self, output: Output<'_>) -> Result<(), SecretError> {
        self.inputs
            .iter()
            .try_for_each(|input| input.permits(output))
    }

    pub(super) fn read_file(&mut self, file: &CanonicalPath) -> Result<(), SecretError> {
        self.read(Input::File(file.clone().into()))
    }

    pub(super) fn read_tree(&mut self, root: &CanonicalPath) -> Result<(), SecretError> {
        self.read(Input::Tree(root.clone().into()))
    }

    pub(super) fn reserve(&mut self, root: &AbsolutePath) -> Result<(), SecretError> {
        let root = root.physical()?;
        self.permitted(Output::Reserved(&root))?;
        self.reserved.push(root);
        Ok(())
    }

    pub(super) fn write_tree(&mut self, root: &AbsolutePath) -> Result<(), SecretError> {
        let root = root.physical()?;
        self.permitted(Output::Tree(&root))?;
        self.trees.push(root);
        Ok(())
    }

    /// Records a file output fed by `feeder`.
    pub(super) fn write_file(
        &mut self,
        dest: &AbsolutePath,
        feeder: impl Into<String>,
    ) -> Result<(), SecretError> {
        let dest = dest.physical()?;
        self.permitted(Output::File(&dest))?;

        let feeder = feeder.into();
        if let Some(first) = self.files.get(&dest) {
            return Err(SecretError::Collision {
                first: first.clone(),
                second: feeder,
                dst: dest.into_inner(),
            });
        }
        if let Some(blocker) = self.file_above(&dest) {
            return Err(SecretError::StructureConflict {
                blocker: blocker.clone(),
                blocked: feeder,
            });
        }
        if let Some(blocked) = self.file_below(&dest) {
            return Err(SecretError::StructureConflict {
                blocker: feeder,
                blocked: blocked.clone(),
            });
        }

        self.files.insert(dest, feeder);
        Ok(())
    }

    /// The feeder of a recorded file that `path` would have to pass through.
    fn file_above(&self, path: &PhysicalPath) -> Option<&String> {
        path.as_path()
            .ancestors()
            .skip(1)
            .find_map(|ancestor| self.files.get(ancestor))
    }

    /// The feeder of a recorded file that lies beneath `path`.
    fn file_below(&self, path: &PhysicalPath) -> Option<&String> {
        // Paths order component-wise, so everything beneath `path` follows
        // it directly.
        self.files
            .range::<PhysicalPath, _>(path..)
            .next()
            .filter(|(next, _)| path.contains(next))
            .map(|(_, feeder)| feeder)
    }
}
