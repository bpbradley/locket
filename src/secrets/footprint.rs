//! What an injection reads and writes, compared by physical location so a
//! link cannot hide an overlap. Locket must never write over something it
//! reads. Which binding may write a file is the registry's business.

use crate::path::{AbsolutePath, CanonicalPath, PhysicalPath};
use crate::secrets::SecretError;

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

/// Every addition is checked against what is already recorded.
#[derive(Debug, Default)]
pub(super) struct Footprint {
    inputs: Vec<Input>,
    trees: Vec<PhysicalPath>,
    reserved: Vec<PhysicalPath>,
    files: Vec<PhysicalPath>,
}

impl Footprint {
    fn outputs(&self) -> impl Iterator<Item = Output<'_>> {
        let files = self.files.iter().map(Output::File);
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

    pub(super) fn write_tree(&mut self, root: &PhysicalPath) -> Result<(), SecretError> {
        self.permitted(Output::Tree(root))?;
        self.trees.push(root.clone());
        Ok(())
    }

    pub(super) fn write_file(&mut self, dest: &PhysicalPath) -> Result<(), SecretError> {
        self.permitted(Output::File(dest))?;
        self.files.push(dest.clone());
        Ok(())
    }
}
