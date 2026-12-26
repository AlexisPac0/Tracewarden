//! `cargo xtask third-party`: what the programs of a package are made of (ADR 0046).
//!
//! Two files, from the same list: the licenses, that whoever gives a program to others has to give with it, and a CycloneDX list of components, that
//! scanners compare with the flaws published since. The list is the one of `cargo` and `npm` for that system, without what only builds or tests.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs, io};

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// The file with the licenses.
pub const LICENSES: &str = "THIRD-PARTY-LICENSES.txt";

/// The file with the components.
pub const COMPONENTS: &str = "components.cdx.json";

/// The programs without a window: where their `Cargo.toml` is, and the crates that make them.
const PROGRAMS: (&str, &[&str]) = ("Cargo.toml", &["tw-core", "tw-sensor", "tw-act", "tw-cli"]);

/// The application.
const APPLICATION: (&str, &[&str]) = ("app/src-tauri/Cargo.toml", &["tw-app"]);

/// Its page.
const PAGE: &str = "app";

/// What the name of a file with a license starts with.
const LICENSE_FILES: [&str; 6] = [
    "LICENSE",
    "LICENCE",
    "COPYING",
    "COPYRIGHT",
    "NOTICE",
    "UNLICENSE",
];

/// A library in our programs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// `cargo` or `npm`.
    pub kind: &'static str,
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// Its license, as SPDX writes it.
    pub license: String,
    /// Where its code is.
    pub repository: Option<String>,
    /// SHA-256 of what was downloaded, when it is known.
    pub sha256: Option<String>,
    /// The libraries that it needs, by address.
    pub needs: BTreeSet<String>,
    /// Its files.
    pub folder: PathBuf,
}

impl Component {
    /// Its address, as [package URLs](https://github.com/package-url/purl-spec) are written.
    #[must_use]
    pub fn address(&self) -> String {
        address(self.kind, &self.name, &self.version)
    }
}

fn address(kind: &str, name: &str, version: &str) -> String {
    // The one character of our names that has a meaning there.
    let name = name.replace('@', "%40");
    let version = version.replace('+', "%2B");
    format!("pkg:{kind}/{name}@{version}")
}

/// `license` as SPDX writes it: a `/` said `OR` before.
fn spdx(license: &str) -> String {
    let words = license.replace('/', " OR ");
    words.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// What is in the programs, in the order of its address, and what we ask for ourselves.
#[derive(Debug, Default)]
pub struct Components {
    /// Each library once.
    pub all: BTreeMap<String, Component>,
    /// Those that our own code needs.
    pub direct: BTreeSet<String>,
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
    resolve: Resolve,
}

#[derive(Deserialize)]
struct Package {
    id: String,
    name: String,
    version: String,
    license: Option<String>,
    repository: Option<String>,
    source: Option<String>,
    manifest_path: PathBuf,
}

#[derive(Deserialize)]
struct Resolve {
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    id: String,
    deps: Vec<Dependency>,
}

#[derive(Deserialize)]
struct Dependency {
    pkg: String,
    dep_kinds: Vec<Kind>,
}

#[derive(Deserialize)]
struct Kind {
    kind: Option<String>,
}

#[derive(Deserialize)]
struct Lock {
    package: Vec<Locked>,
}

#[derive(Deserialize)]
struct Locked {
    name: String,
    version: String,
    checksum: Option<String>,
}

impl Components {
    /// Adds what the crates `programs` are made of, from the answer of `cargo metadata` and the `Cargo.lock` beside.
    ///
    /// # Errors
    ///
    /// Text that is not what `cargo` writes, or a library without a license.
    pub fn add_cargo(
        &mut self,
        metadata: &str,
        lock: &str,
        programs: &[&str],
    ) -> Result<(), String> {
        let metadata: Metadata =
            serde_json::from_str(metadata).map_err(|error| format!("cargo metadata: {error}"))?;
        let lock: Lock = toml::from_str(lock).map_err(|error| format!("Cargo.lock: {error}"))?;
        let packages: BTreeMap<&str, &Package> = metadata
            .packages
            .iter()
            .map(|package| (package.id.as_str(), package))
            .collect();
        let nodes: BTreeMap<&str, &Node> = metadata
            .resolve
            .nodes
            .iter()
            .map(|node| (node.id.as_str(), node))
            .collect();

        let mut waiting = Vec::new();
        for program in programs {
            let found = metadata
                .packages
                .iter()
                .find(|package| package.source.is_none() && package.name == *program)
                .ok_or_else(|| format!("cargo knows no {program}"))?;
            waiting.push(found.id.as_str());
        }
        let mut seen = BTreeSet::new();
        while let Some(id) = waiting.pop() {
            if !seen.insert(id) {
                continue;
            }
            let (Some(package), Some(node)) = (packages.get(id), nodes.get(id)) else {
                return Err(format!("cargo says nothing of {id}"));
            };
            let mut needs = BTreeSet::new();
            for dependency in &node.deps {
                // The others only build or test it.
                if !dependency.dep_kinds.iter().any(|kind| kind.kind.is_none()) {
                    continue;
                }
                waiting.push(&dependency.pkg);
                if let Some(needed) = packages.get(dependency.pkg.as_str()) {
                    if needed.source.is_some() {
                        needs.insert(address("cargo", &needed.name, &needed.version));
                    }
                }
            }
            if package.source.is_none() {
                self.direct.extend(needs);
                continue;
            }
            let license = package
                .license
                .as_ref()
                .ok_or_else(|| format!("{} has no license", package.name))?;
            let component = Component {
                kind: "cargo",
                name: package.name.clone(),
                version: package.version.clone(),
                license: spdx(license),
                repository: package.repository.clone(),
                sha256: lock
                    .package
                    .iter()
                    .find(|one| one.name == package.name && one.version == package.version)
                    .and_then(|one| one.checksum.clone()),
                needs,
                folder: package
                    .manifest_path
                    .parent()
                    .unwrap_or(Path::new("."))
                    .to_path_buf(),
            };
            self.all.insert(component.address(), component);
        }
        Ok(())
    }

    /// Adds what the page in `folder` is made of, from its `package-lock.json`.
    ///
    /// # Errors
    ///
    /// Text that is not what `npm` writes, or a library without a license.
    pub fn add_npm(&mut self, lock: &str, folder: &Path) -> Result<(), String> {
        #[derive(Deserialize)]
        struct Lock {
            packages: BTreeMap<String, Entry>,
        }
        #[derive(Deserialize)]
        struct Entry {
            version: Option<String>,
            license: Option<String>,
            #[serde(default)]
            dev: bool,
            #[serde(default)]
            dependencies: BTreeMap<String, String>,
        }
        const FOLDER: &str = "node_modules/";
        let lock: Lock =
            serde_json::from_str(lock).map_err(|error| format!("package-lock.json: {error}"))?;
        // One that is in the folder of another would be a second version of it: there is none, and it would be looked for here.
        let addresses = |entry: &Entry| -> Result<BTreeSet<String>, String> {
            entry
                .dependencies
                .keys()
                .map(|name| {
                    let version = lock
                        .packages
                        .get(&format!("{FOLDER}{name}"))
                        .and_then(|entry| entry.version.as_ref())
                        .ok_or_else(|| format!("{name} is not in package-lock.json"))?;
                    Ok(address("npm", name, version))
                })
                .collect()
        };
        for (path, entry) in &lock.packages {
            if entry.dev {
                continue;
            }
            let needs = addresses(entry)?;
            let Some(name) = path.strip_prefix(FOLDER) else {
                self.direct.extend(needs);
                continue;
            };
            let (Some(version), Some(license)) = (&entry.version, &entry.license) else {
                return Err(format!("{name} has no version or no license"));
            };
            let component = Component {
                kind: "npm",
                name: name.to_owned(),
                version: version.clone(),
                license: license.clone(),
                repository: Some(format!("https://www.npmjs.com/package/{name}")),
                sha256: None,
                needs,
                folder: folder.join(path),
            };
            self.all.insert(component.address(), component);
        }
        Ok(())
    }

    /// The list for scanners, in [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/), of the version `version` of Tracewarden.
    #[must_use]
    pub fn as_cyclonedx(&self, version: &str) -> Value {
        const OURSELVES: &str = "tracewarden";
        let components: Vec<Value> = self
            .all
            .iter()
            .map(|(address, one)| {
                let mut component = json!({
                    "type": "library",
                    "bom-ref": address,
                    "name": one.name,
                    "version": one.version,
                    "purl": address,
                    "licenses": [{ "expression": one.license }],
                });
                if let Some(sha256) = &one.sha256 {
                    component["hashes"] = json!([{ "alg": "SHA-256", "content": sha256 }]);
                }
                if let Some(repository) = &one.repository {
                    component["externalReferences"] =
                        json!([{ "type": "website", "url": repository }]);
                }
                component
            })
            .collect();
        let mut dependencies = vec![json!({ "ref": OURSELVES, "dependsOn": self.direct })];
        for (address, one) in &self.all {
            dependencies.push(json!({ "ref": address, "dependsOn": one.needs }));
        }
        let mut list = json!({
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "application",
                    "bom-ref": OURSELVES,
                    "name": OURSELVES,
                    "version": version,
                    "licenses": [{ "expression": "Apache-2.0 OR MIT" }],
                },
            },
            "components": components,
            "dependencies": dependencies,
        });
        // Optional, but the attestations of GitHub refuse a list without it.
        list["serialNumber"] = serial_number(&list).into();
        list
    }

    /// The licenses: who asks for which, then each text once, with those that it is for.
    ///
    /// # Errors
    ///
    /// A folder that cannot be read.
    pub fn licenses(&self) -> Result<String, String> {
        let mut texts: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut without = Vec::new();
        let mut out = String::from(
            "Tracewarden is made with the libraries below, and with the standard library of Rust\n\
             (https://github.com/rust-lang/rust, MIT OR Apache-2.0). Thank you to those who write them.\n\n",
        );
        for one in self.all.values() {
            let title = format!("{} {}", one.name, one.version);
            // Writing to a string cannot fail.
            let _ = write!(out, "{title}: {}", one.license);
            // Some licenses want to be able to find the code.
            if let Some(repository) = &one.repository {
                let _ = write!(out, ", {repository}");
            }
            out.push('\n');
            let found = license_texts(&one.folder)
                .map_err(|error| format!("{}: {error}", one.folder.display()))?;
            if found.is_empty() {
                without.push(title.clone());
            }
            for text in found {
                texts.entry(text).or_default().push(title.clone());
            }
        }
        if !without.is_empty() {
            let _ = writeln!(
                out,
                "\nThese come without the text of their license, which is the one of LICENSE-APACHE, LICENSE-MIT or below: {}.",
                without.join(", ")
            );
        }
        // Those of the most libraries first.
        let mut texts: Vec<_> = texts.into_iter().collect();
        texts.sort_by_key(|(_, who)| std::cmp::Reverse(who.len()));
        for (text, who) in texts {
            let line = "=".repeat(80);
            let _ = write!(out, "\n{line}\n{}\n{line}\n\n{text}\n", who.join(", "));
        }
        Ok(out)
    }
}

/// The number of `list`, as a UUID. It comes from what is in it: made again from the same commit, the list is the same to the byte.
fn serial_number(list: &Value) -> String {
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&Sha256::digest(list.to_string())[..16]);
    // Version 8, "made in a way of our own", and the variant that all have.
    bytes[6] = bytes[6] & 0x0f | 0x80;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    let number = u128::from_be_bytes(bytes);
    let digits = format!("{number:032x}");
    let parts = [
        &digits[..8],
        &digits[8..12],
        &digits[12..16],
        &digits[16..20],
        &digits[20..],
    ];
    format!("urn:uuid:{}", parts.join("-"))
}

/// The texts of the licenses in `folder`, without the spaces that make two of them look different.
fn license_texts(folder: &Path) -> io::Result<BTreeSet<String>> {
    let mut texts = BTreeSet::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_uppercase();
        if !LICENSE_FILES.iter().any(|start| name.starts_with(start)) || !entry.path().is_file() {
            continue;
        }
        let text = String::from_utf8_lossy(&fs::read(entry.path())?).into_owned();
        let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
        texts.insert(lines.join("\n").trim_matches('\n').to_owned());
    }
    Ok(texts)
}

/// Writes both files in `out`, for the programs of `target`, such as `x86_64-unknown-linux-gnu`. From the root of the repository. The application is
/// left out if it cannot have been built, for lack of `npm ci`.
///
/// # Errors
///
/// What was missing, in words.
pub fn write(target: &str, version: &str, out: &Path) -> Result<String, String> {
    let read = |path: &Path| {
        fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
    };
    let page = Path::new(PAGE);
    let has_application = page.join("node_modules").is_dir();
    let mut components = Components::default();
    for (manifest, programs) in [Some(PROGRAMS), has_application.then_some(APPLICATION)]
        .into_iter()
        .flatten()
    {
        let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let metadata = Command::new(cargo)
            .args(["metadata", "--format-version=1", "--locked"])
            .args(["--filter-platform", target, "--manifest-path", manifest])
            .output()
            .map_err(|error| format!("cargo metadata: {error}"))?;
        if !metadata.status.success() {
            return Err(String::from_utf8_lossy(&metadata.stderr).into_owned());
        }
        components.add_cargo(
            &String::from_utf8_lossy(&metadata.stdout),
            &read(&Path::new(manifest).with_file_name("Cargo.lock"))?,
            programs,
        )?;
    }
    if has_application {
        components.add_npm(&read(&page.join("package-lock.json"))?, page)?;
    }

    let cannot_write = |error| format!("{}: {error}", out.display());
    fs::create_dir_all(out).map_err(cannot_write)?;
    fs::write(out.join(LICENSES), components.licenses()?).map_err(cannot_write)?;
    let list = format!("{:#}\n", components.as_cyclonedx(version));
    fs::write(out.join(COMPONENTS), list).map_err(cannot_write)?;
    Ok(format!(
        "{} libraries for {target}, {} the application, in {}",
        components.all.len(),
        if has_application { "with" } else { "without" },
        out.display()
    ))
}
