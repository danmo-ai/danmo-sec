use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use agent_core::{RunResolveContext, Workspace, WorkspaceContext, WorkspaceResolver};
use danmo_sec_domain::validate_relative_path;

use crate::AgentRunnerError;

#[derive(Debug, Clone, Default)]
pub struct WorkspaceRegistry {
    roots: Arc<RwLock<BTreeMap<String, PathBuf>>>,
}

impl WorkspaceRegistry {
    pub fn register(
        &self,
        scan_id: &str,
        repository_root: &Path,
    ) -> Result<PathBuf, AgentRunnerError> {
        let root = repository_root
            .canonicalize()
            .map_err(|error| AgentRunnerError::Workspace(error.to_string()))?;
        if !root.is_dir() {
            return Err(AgentRunnerError::Workspace(
                "repository root is not a directory".into(),
            ));
        }
        self.roots
            .write()
            .map_err(|_| AgentRunnerError::Workspace("workspace registry lock poisoned".into()))?
            .insert(scan_id.into(), root.clone());
        Ok(root)
    }

    pub fn unregister(&self, scan_id: &str) {
        if let Ok(mut roots) = self.roots.write() {
            roots.remove(scan_id);
        }
    }
}

impl WorkspaceResolver for WorkspaceRegistry {
    fn resolve(&self, context: &RunResolveContext) -> Option<Arc<dyn Workspace>> {
        let root = self.roots.read().ok()?.get(&context.project_id).cloned()?;
        Some(Arc::new(ReadOnlyWorkspace {
            context: WorkspaceContext {
                root,
                accessible_directories: Vec::new(),
            },
        }))
    }
}

#[derive(Debug)]
struct ReadOnlyWorkspace {
    context: WorkspaceContext,
}

impl ReadOnlyWorkspace {
    fn resolve_read(&self, path: &str) -> Result<PathBuf, String> {
        validate_relative_path(path).map_err(|error| error.to_string())?;
        let candidate = self.context.root.join(path);
        let resolved = candidate
            .canonicalize()
            .map_err(|error| format!("resolve {path}: {error}"))?;
        if !resolved.starts_with(&self.context.root) {
            return Err("path escapes the repository root".into());
        }
        Ok(resolved)
    }
}

impl Workspace for ReadOnlyWorkspace {
    fn context(&self) -> &WorkspaceContext {
        &self.context
    }

    fn resolve_path(&self, path: &str, mutable: bool) -> Result<PathBuf, String> {
        if mutable {
            return Err("security review workspaces are read-only".into());
        }
        self.resolve_read(path)
    }

    fn resolve_read_path(&self, path: &str) -> Result<PathBuf, String> {
        self.resolve_read(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_rejects_mutation_traversal_and_symlink_escape() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() {}").unwrap();
        let workspace = ReadOnlyWorkspace {
            context: WorkspaceContext {
                root: root.canonicalize().unwrap(),
                accessible_directories: Vec::new(),
            },
        };
        assert!(workspace.resolve_read_path("src/main.rs").is_ok());
        assert!(workspace.resolve_read_path("../secret").is_err());
        assert!(workspace.resolve_path("src/main.rs", true).is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(temp.path(), root.join("src/escape")).unwrap();
            assert!(workspace.resolve_read_path("src/escape").is_err());
        }
    }
}
