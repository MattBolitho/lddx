pub mod pe;

use std::{
    error::Error,
    io::Read,
    path::{Path, PathBuf},
};

/// A dynamic dependency of a binary.
#[derive(Debug)]
pub struct DynamicDependency {
    resolved_path: PathBuf,
}

impl DynamicDependency {
    /// Initialises a new `DynamicDependency`.
    ///
    /// # Parameters
    ///
    /// - `resolved_path` - The resolved path of the dependency.
    #[must_use]
    pub const fn new(resolved_path: PathBuf) -> Self {
        Self { resolved_path }
    }

    /// The full path to the binary containing the dependency.
    pub fn resolved_path(&self) -> &Path {
        &self.resolved_path
    }

    /// Gets the name of the dependency (usually the file name).
    pub fn name(&self) -> Option<&str> {
        self.resolved_path
            .file_name()
            .and_then(|os_str| os_str.to_str())
    }
}

/// A type that is able to parse dynamic dependencies from a binary.
pub trait DynamicDependencyParser {
    /// Parses a single layer of dynamic dependencies from binary data.
    ///
    /// # Parameters
    ///
    /// - `data` - The binary data to parse. The reader should be positioned at the start of the binary.
    fn parse_dependencies(&self, data: impl Read)
    -> Result<Vec<DynamicDependency>, Box<dyn Error>>;
}
