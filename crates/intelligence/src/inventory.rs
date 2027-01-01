use serde_json::Value;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use crate::{DependencyInput, IntelligenceError};

const LOCKFILES: &[&str] = &["Cargo.lock", "package-lock.json", "poetry.lock", "uv.lock"];
const MAX_LOCKFILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_LOCKFILES: usize = 100;
const MAX_DEPENDENCIES: usize = 200_000;

pub fn inventory_repository(root: &Path) -> Result<Vec<DependencyInput>, IntelligenceError> {
    let root = root.canonicalize()?;
    if !root.is_dir() {
        return Err(IntelligenceError::Inventory(
            "repository root is not a directory".into(),
        ));
    }
    let mut files = Vec::new();
    collect_lockfiles(&root, &mut files)?;
    files.sort();
    let mut dependencies = Vec::new();
    for path in files {
        let source_file = path
            .strip_prefix(&root)
            .map_err(|_| IntelligenceError::Inventory("lockfile escapes repository".into()))?
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = std::fs::read(&path)?;
        match path.file_name().and_then(|name| name.to_str()) {
            Some("Cargo.lock") => parse_cargo_lock(&bytes, &source_file, &mut dependencies)?,
            Some("package-lock.json") => {
                parse_package_lock(&bytes, &source_file, &mut dependencies)?;
            }
            Some("poetry.lock" | "uv.lock") => {
                parse_python_lock(&bytes, &source_file, &mut dependencies)?;
            }
            _ => {}
        }
        if dependencies.len() > MAX_DEPENDENCIES {
            return Err(IntelligenceError::Inventory(
                "dependency count exceeds limit".into(),
            ));
        }
    }
    let mut unique = BTreeSet::new();
    dependencies.retain(|dependency| {
        unique.insert((
            dependency.ecosystem.clone(),
            dependency.name.clone(),
            dependency.version.clone(),
            dependency.source_file.clone(),
        ))
    });
    Ok(dependencies)
}

fn collect_lockfiles(directory: &Path, output: &mut Vec<PathBuf>) -> Result<(), IntelligenceError> {
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            if matches!(
                entry.file_name().to_str(),
                Some(".git" | "node_modules" | "target" | ".venv")
            ) {
                continue;
            }
            collect_lockfiles(&path, output)?;
        } else if file_type.is_file()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| LOCKFILES.contains(&name))
        {
            if entry.metadata()?.len() > MAX_LOCKFILE_BYTES {
                return Err(IntelligenceError::Inventory(format!(
                    "lockfile exceeds size limit: {}",
                    path.display()
                )));
            }
            output.push(path);
            if output.len() > MAX_LOCKFILES {
                return Err(IntelligenceError::Inventory("too many lockfiles".into()));
            }
        }
    }
    Ok(())
}

fn parse_cargo_lock(
    bytes: &[u8],
    source: &str,
    output: &mut Vec<DependencyInput>,
) -> Result<(), IntelligenceError> {
    let value: toml::Value = toml::from_str(
        std::str::from_utf8(bytes)
            .map_err(|error| IntelligenceError::Inventory(error.to_string()))?,
    )?;
    for package in value
        .get("package")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(name) = package.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        let Some(version) = package.get("version").and_then(toml::Value::as_str) else {
            continue;
        };
        output.push(dependency("crates.io", name, version, source));
    }
    Ok(())
}

fn parse_python_lock(
    bytes: &[u8],
    source: &str,
    output: &mut Vec<DependencyInput>,
) -> Result<(), IntelligenceError> {
    let value: toml::Value = toml::from_str(
        std::str::from_utf8(bytes)
            .map_err(|error| IntelligenceError::Inventory(error.to_string()))?,
    )?;
    for package in value
        .get("package")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(name) = package.get("name").and_then(toml::Value::as_str) else {
            continue;
        };
        let Some(version) = package.get("version").and_then(toml::Value::as_str) else {
            continue;
        };
        output.push(dependency("PyPI", name, version, source));
    }
    Ok(())
}

fn parse_package_lock(
    bytes: &[u8],
    source: &str,
    output: &mut Vec<DependencyInput>,
) -> Result<(), IntelligenceError> {
    let value: Value = serde_json::from_slice(bytes)?;
    if let Some(packages) = value.get("packages").and_then(Value::as_object) {
        for (path, package) in packages {
            if path.is_empty() {
                continue;
            }
            let Some(version) = package.get("version").and_then(Value::as_str) else {
                continue;
            };
            let name = package
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| path.rsplit("node_modules/").next().map(str::to_owned))
                .ok_or_else(|| {
                    IntelligenceError::Inventory("npm package name is missing".into())
                })?;
            output.push(dependency("npm", &name, version, source));
        }
    } else if let Some(dependencies) = value.get("dependencies") {
        parse_npm_v1(dependencies, source, output)?;
    }
    Ok(())
}

fn parse_npm_v1(
    value: &Value,
    source: &str,
    output: &mut Vec<DependencyInput>,
) -> Result<(), IntelligenceError> {
    if let Some(packages) = value.as_object() {
        for (name, package) in packages {
            if let Some(version) = package.get("version").and_then(Value::as_str) {
                output.push(dependency("npm", name, version, source));
            }
            if let Some(nested) = package.get("dependencies") {
                parse_npm_v1(nested, source, output)?;
            }
        }
    }
    Ok(())
}

fn dependency(ecosystem: &str, name: &str, version: &str, source_file: &str) -> DependencyInput {
    DependencyInput {
        ecosystem: ecosystem.into(),
        name: name.into(),
        version: version.into(),
        purl: Some(format!(
            "pkg:{}//{}@{}",
            ecosystem_purl(ecosystem),
            name,
            version
        )),
        source_file: source_file.into(),
    }
}

fn ecosystem_purl(ecosystem: &str) -> &str {
    match ecosystem {
        "crates.io" => "cargo",
        "PyPI" => "pypi",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventories_supported_lockfiles_without_following_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("Cargo.lock"),
            "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n",
        )
        .unwrap();
        std::fs::create_dir(temp.path().join("web")).unwrap();
        std::fs::write(
            temp.path().join("web/package-lock.json"),
            "{\"packages\":{\"node_modules/react\":{\"version\":\"19.0.0\"}}}",
        )
        .unwrap();
        std::fs::write(
            temp.path().join("poetry.lock"),
            "[[package]]\nname = \"django\"\nversion = \"5.0.0\"\n",
        )
        .unwrap();
        let inventory = inventory_repository(temp.path()).unwrap();
        assert_eq!(inventory.len(), 3);
        assert!(inventory
            .iter()
            .any(|dependency| dependency.ecosystem == "npm" && dependency.name == "react"));
        assert!(inventory
            .iter()
            .any(|dependency| dependency.ecosystem == "PyPI" && dependency.name == "django"));
    }
}
