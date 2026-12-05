//! Files that tools run on their own (build scripts, hooks, shell rc files): writing one is how code runs later.

const NAMES: &[&str] = &[
	"package.json",
	"makefile",
	"gnumakefile",
	"build.rs",
	"cargo.toml",
	"pyproject.toml",
	"setup.py",
	"setup.cfg",
	"tox.ini",
	"noxfile.py",
	"conftest.py",
	"dockerfile",
	"containerfile",
	"compose.yml",
	"compose.yaml",
	"justfile",
	".justfile",
	"taskfile.yml",
	"taskfile.yaml",
	"rakefile",
	"gemfile",
	"build.gradle",
	"build.gradle.kts",
	"settings.gradle",
	"settings.gradle.kts",
	"gradlew",
	"pom.xml",
	"cmakelists.txt",
	"meson.build",
	".envrc",
	".pre-commit-config.yaml",
	"lefthook.yml",
	".gitattributes",
	".gitmodules",
	".yarnrc",
	".yarnrc.yml",
	".pnpmfile.cjs",
	".bashrc",
	".bash_profile",
	".profile",
	".zshrc",
	".zshenv",
	".zprofile",
];
const DIRS: &[&str] = &[".github", ".vscode", ".idea", ".devcontainer", ".husky"];

/// `rel` is `/`-separated and relative to an allowed folder.
pub fn is_autorun(rel: &str) -> bool {
	let segs: Vec<String> = rel.split('/').map(|s| s.to_ascii_lowercase()).collect();
	let Some(name) = segs.last() else { return false };
	let dirs = &segs[..segs.len() - 1];
	if dirs.iter().any(|d| DIRS.contains(&d.as_str())) || DIRS.contains(&name.as_str()) {
		return true;
	}
	if dirs.windows(2).any(|w| w[0] == ".git" && w[1] == "info")
		|| (dirs.last().map(String::as_str) == Some(".cargo") && (name == "config" || name == "config.toml"))
	{
		return true;
	}
	NAMES.contains(&name.as_str())
		|| name.ends_with(".mk")
		|| (name.starts_with("docker-compose") && (name.ends_with(".yml") || name.ends_with(".yaml")))
}

use crate::rules::{verdict, Level};
use crate::sandbox::secrets::{is_secret_name, is_write_protected};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const DEPTH: usize = 8;
const ENTRIES: usize = 20_000;
const COPY_MAX: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
	size: u64,
	mtime: u128,
	sha: [u8; 32],
	dir: bool,
}

/// What a bounded walk of a folder found: autorun files (with copies for a revert) and the paths bash must not touch.
pub struct Snapshot {
	root: PathBuf,
	store: PathBuf,
	files: BTreeMap<String, Seen>,
	pub masks: Vec<PathBuf>,
	pub write_denies: Vec<PathBuf>,
	/// The part of `masks` and `write_denies` that is not from `.yenarules`: secret names, write-protected files. Seatbelt
	/// takes only these and applies the rules as path rules, which also know their `!` exceptions.
	pub secret_masks: Vec<PathBuf>,
	pub protected_writes: Vec<PathBuf>,
	pub autorun_paths: Vec<PathBuf>,
	pub truncated: bool,
}

fn seen(p: &Path) -> Option<Seen> {
	let m = fs::symlink_metadata(p).ok()?;
	let mtime = m
		.modified()
		.ok()
		.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
		.map(|d| d.as_nanos())
		.unwrap_or(0);
	let sha = if m.is_file() {
		Sha256::digest(fs::read(p).ok()?).into()
	} else {
		[0; 32]
	};
	Some(Seen {
		size: m.len(),
		mtime,
		sha,
		dir: m.is_dir(),
	})
}

fn walk(root: &Path, mut visit: impl FnMut(&str, &Path, &fs::Metadata) -> bool) -> bool {
	let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
	let mut count = 0;
	while let Some((dir, rel, depth)) = stack.pop() {
		let Ok(rd) = fs::read_dir(&dir) else { continue };
		for e in rd.filter_map(Result::ok) {
			count += 1;
			if count > ENTRIES {
				return true;
			}
			let name = e.file_name().to_string_lossy().into_owned();
			let r = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
			let Ok(m) = e.path().symlink_metadata() else { continue };
			let descend = visit(&r, &e.path(), &m);
			let skip = name == "node_modules" || r == ".git/objects";
			if descend && m.is_dir() && !skip && depth + 1 < DEPTH {
				stack.push((e.path(), r, depth + 1));
			}
		}
	}
	false
}

/// What a walk leaves out and does not enter: secret names and paths a `.yenarules` closes for reading. `take` and
/// `compare` must skip the same paths, or what one never saw looks new to the other.
fn hidden(root: &Path, rel: &str, path: &Path, m: &fs::Metadata) -> bool {
	let name = rel.rsplit('/').next().unwrap_or("");
	is_secret_name(name) || verdict(root, path, m.is_dir()).read == Level::Deny
}

impl Snapshot {
	/// `store` is a private dir outside every sandbox-writable path; copies of autorun files up to 1 MiB go there.
	pub fn take(root: &Path, store: &Path) -> Snapshot {
		let mut s = Snapshot {
			root: root.to_path_buf(),
			store: store.to_path_buf(),
			files: BTreeMap::new(),
			masks: vec![],
			write_denies: vec![],
			secret_masks: vec![],
			protected_writes: vec![],
			autorun_paths: vec![],
			truncated: false,
		};
		let _ = crate::fsutil::private_dir(store);
		let mut copies = 0usize;
		s.truncated = walk(root, |rel, path, m| {
			let segs: Vec<&str> = rel.split('/').collect();
			if hidden(root, rel, path, m) {
				if is_secret_name(segs.last().copied().unwrap_or("")) {
					s.secret_masks.push(path.to_path_buf());
				}
				s.masks.push(path.to_path_buf());
				return false;
			}
			let v = verdict(root, path, m.is_dir());
			if is_write_protected(&segs) {
				s.protected_writes.push(path.to_path_buf());
			}
			if is_write_protected(&segs) || v.write != Level::Free {
				s.write_denies.push(path.to_path_buf());
			}
			if is_autorun(rel) {
				s.autorun_paths.push(path.to_path_buf());
				if let Some(e) = seen(path) {
					if m.is_file() && e.size <= COPY_MAX {
						let copy = store.join(format!("{copies}"));
						copies += 1;
						if fs::copy(path, &copy).is_ok() {
							s.files.insert(format!("{rel}\0{}", copy.display()), e.clone());
						}
					} else {
						s.files.insert(format!("{rel}\0"), e.clone());
					}
				}
			}
			true
		});
		s
	}

	fn known(&self) -> BTreeMap<String, (Seen, Option<PathBuf>)> {
		self.files
			.iter()
			.map(|(k, v)| {
				let (rel, copy) = k.split_once('\0').unwrap_or((k, ""));
				(
					rel.to_string(),
					(v.clone(), if copy.is_empty() { None } else { Some(PathBuf::from(copy)) }),
				)
			})
			.collect()
	}

	/// Autorun paths that are changed or gone since the snapshot, plus new ones when the snapshot saw the whole folder
	/// (a cut walk cannot tell a new file from one it never reached). Relative, sorted.
	pub fn compare(&self) -> Vec<String> {
		let before = self.known();
		let mut changed: Vec<String> = before
			.iter()
			.filter(|(rel, (b, _))| match seen(&self.root.join(rel)) {
				Some(now) => !(b.dir && now.dir) && *b != now,
				None => true,
			})
			.map(|(rel, _)| rel.clone())
			.collect();
		if !self.truncated {
			let mut new = vec![];
			let cut = walk(&self.root, |rel, path, m| {
				if hidden(&self.root, rel, path, m) {
					return false;
				}
				if is_autorun(rel) && !before.contains_key(rel) {
					new.push(rel.to_string());
				}
				true
			});
			if !cut {
				changed.extend(new);
			}
		}
		changed.sort();
		changed.dedup();
		changed
	}

	/// Puts autorun files back: copies restored, new files removed, new folders removed only once empty (never with what
	/// is inside). False when something could not be restored.
	pub fn revert(&self, changed: &[String]) -> bool {
		let before = self.known();
		let mut ok = true;
		let mut sorted: Vec<&String> = changed.iter().collect();
		sorted.sort_by_key(|r| std::cmp::Reverse(r.len()));
		for rel in sorted {
			let path = self.root.join(rel);
			match before.get(rel.as_str()) {
				Some((b, Some(copy))) if !b.dir => {
					ok &= fs::copy(copy, &path).is_ok();
				}
				Some((b, None)) if b.dir => {}
				Some(_) => ok = false,
				None => {
					let Ok(m) = fs::symlink_metadata(&path) else { continue };
					let gone = if m.is_dir() {
						fs::remove_dir(&path)
					} else {
						fs::remove_file(&path)
					};
					ok &= gone.is_ok();
				}
			}
		}
		ok
	}
}

impl Drop for Snapshot {
	fn drop(&mut self) {
		let _ = fs::remove_dir_all(&self.store);
	}
}
