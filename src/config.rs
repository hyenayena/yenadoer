//! The doer's config dir: `key` (the static private key) and `config.json`; read fresh before every op.

use crate::fsutil::{private_dir, read_small, write_private};
use crate::noise::generate_keypair;
use crate::sandbox::secrets::{is_secret_name, HOME_SECRET_DIRS};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const CONFIG_FILE: &str = "config.json";
const KEY_FILE: &str = "key";
const CONFIG_MAX: u64 = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
	pub url: String,
	pub pin: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
	pub id: String,
	pub psk: String,
	pub expires: u32,
	pub url: String,
}

impl std::fmt::Debug for Pending {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("Pending")
			.field("url", &self.url)
			.field("expires", &self.expires)
			.finish_non_exhaustive()
	}
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Folder {
	pub name: String,
	pub path: String,
	pub net: bool,
	pub confirm: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
	pub v: u32,
	pub server: Option<Server>,
	pub pending: Option<Pending>,
	pub folders: Vec<Folder>,
	pub notify: bool,
}

impl Default for Config {
	fn default() -> Self {
		Config {
			v: 1,
			server: None,
			pending: None,
			folders: vec![],
			notify: false,
		}
	}
}

/// The static key: private bytes only inside, `Debug` prints `Key(..)`.
#[derive(Clone)]
pub struct Key {
	pub private: [u8; 32],
	pub public: [u8; 32],
}

impl std::fmt::Debug for Key {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.write_str("Key(..)")
	}
}

pub fn hex(b: &[u8]) -> String {
	b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
	if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
		return None;
	}
	let mut out = [0u8; N];
	for (i, b) in out.iter_mut().enumerate() {
		*b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
	}
	Some(out)
}

fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
	use snow::params::DHChoice;
	use snow::resolvers::{CryptoResolver, DefaultResolver};
	let mut dh = DefaultResolver.resolve_dh(&DHChoice::Curve25519).expect("x25519");
	dh.set(private);
	let mut out = [0u8; 32];
	out.copy_from_slice(dh.pubkey());
	out
}

pub struct Store {
	pub dir: PathBuf,
}

impl Store {
	pub fn new(dir: PathBuf) -> Self {
		Store { dir }
	}

	pub fn load(&self) -> Result<Config, String> {
		private_dir(&self.dir).map_err(|e| e.to_string())?;
		match read_small(&self.dir.join(CONFIG_FILE), CONFIG_MAX).map_err(|e| e.to_string())? {
			None => Ok(Config::default()),
			Some(bytes) => {
				let c: Config = serde_json::from_slice(&bytes).map_err(|e| format!("config.json is not valid: {e}"))?;
				if c.v != 1 {
					return Err("config.json has an unknown version".into());
				}
				Ok(c)
			}
		}
	}

	pub fn save(&self, c: &Config) -> Result<(), String> {
		private_dir(&self.dir).map_err(|e| e.to_string())?;
		let text = serde_json::to_vec_pretty(c).map_err(|e| e.to_string())?;
		write_private(&self.dir.join(CONFIG_FILE), &text, 0o600).map_err(|e| e.to_string())
	}

	pub fn key(&self) -> Result<Option<Key>, String> {
		private_dir(&self.dir).map_err(|e| e.to_string())?;
		let Some(bytes) = read_small(&self.dir.join(KEY_FILE), 128).map_err(|e| e.to_string())? else {
			return Ok(None);
		};
		let text = String::from_utf8(bytes).map_err(|_| "the key file is damaged")?;
		let private = unhex::<32>(text.trim()).ok_or("the key file is damaged")?;
		Ok(Some(Key {
			private,
			public: x25519_public(&private),
		}))
	}

	pub fn key_or_new(&self) -> Result<Key, String> {
		if let Some(k) = self.key()? {
			return Ok(k);
		}
		self.new_key()
	}

	/// A new key makes every old pin useless (unpair).
	pub fn new_key(&self) -> Result<Key, String> {
		let (private, public) = generate_keypair().map_err(|e| e.to_string())?;
		write_private(&self.dir.join(KEY_FILE), (hex(&private) + "\n").as_bytes(), 0o600).map_err(|e| e.to_string())?;
		Ok(Key { private, public })
	}
}

pub const SYSTEM_DIRS: &[&str] = &[
	"/etc", "/usr", "/bin", "/sbin", "/var", "/private", "/System", "/Library", "/opt", "/dev", "/proc", "/sys", "/boot", "/root",
];

const WINDOWS_SYSTEM: &[&str] = &["c:\\windows", "c:\\program files", "c:\\program files (x86)", "c:\\programdata"];
const WINDOWS_SYSTEM_ENV: &[&str] = &[
	"SystemRoot",
	"windir",
	"ProgramFiles",
	"ProgramFiles(x86)",
	"ProgramW6432",
	"ProgramData",
];

/// The Windows system folders: the usual places, and wherever the environment says they are (another drive).
pub fn windows_system_roots() -> Vec<String> {
	let mut roots: Vec<String> = WINDOWS_SYSTEM.iter().map(|s| s.to_string()).collect();
	roots.extend(
		WINDOWS_SYSTEM_ENV
			.iter()
			.filter_map(|k| std::env::var(k).ok())
			.filter(|v| !v.is_empty()),
	);
	roots
}

/// Whether a Windows path lies in one of `roots`, by whole components and ignoring case. Canonical paths carry the
/// `\\?\` prefix, which a plain prefix test on "c:\windows" never matches.
pub fn windows_system(path: &str, roots: &[String]) -> bool {
	let norm = |p: &str| -> Vec<String> {
		let p = p.strip_prefix(r"\\?\").unwrap_or(p);
		p.split(['\\', '/'])
			.filter(|c| !c.is_empty())
			.map(|c| c.to_ascii_lowercase())
			.collect()
	};
	let path = norm(path);
	roots
		.iter()
		.map(|r| norm(r))
		.any(|r| !r.is_empty() && r.len() <= path.len() && path[..r.len()] == r[..])
}

fn within(child: &Path, dir: &Path) -> bool {
	child == dir || child.starts_with(dir)
}

pub fn valid_name(name: &str) -> bool {
	!name.is_empty()
		&& name.len() <= 64
		&& name.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
		&& name
			.bytes()
			.all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

pub struct AllowContext<'a> {
	pub home: Option<&'a Path>,
	pub protected: &'a [PathBuf],
	pub system: &'a [&'a str],
}

/// Adds an allowed folder after every refusal rule of README.md.
pub fn allow(c: &mut Config, dir: &Path, name: Option<&str>, net: bool, confirm: bool, ctx: &AllowContext) -> Result<Folder, String> {
	let real = fs::canonicalize(dir).map_err(|_| format!("{} does not exist", dir.display()))?;
	let meta = fs::metadata(&real).map_err(|e| e.to_string())?;
	if !meta.is_dir() {
		return Err(format!("{} is not a folder", real.display()));
	}
	if real.parent().is_none() {
		return Err("the whole disk cannot be allowed".into());
	}
	if ctx.system.iter().any(|s| within(&real, Path::new(s))) || windows_system(&real.to_string_lossy(), &windows_system_roots()) {
		return Err(format!("{} is a system folder", real.display()));
	}
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		if meta.uid() != crate::platform::uid() {
			return Err(format!("{} belongs to another user", real.display()));
		}
	}
	if let Some(home) = ctx.home {
		let home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
		if within(&home, &real) {
			return Err("the home folder or a folder above it cannot be allowed; allow a project folder inside it".into());
		}
		for s in HOME_SECRET_DIRS {
			if within(&real, &home.join(s)) {
				return Err(format!("{} holds secrets and cannot be allowed", real.display()));
			}
		}
	}
	for p in ctx.protected {
		let p = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
		if within(&real, &p) || within(&p, &real) {
			return Err(format!("{} holds the doer's own files and cannot be allowed", real.display()));
		}
	}
	if real.components().any(|c| is_secret_name(&c.as_os_str().to_string_lossy())) {
		return Err(format!("{} is inside a secrets folder", real.display()));
	}
	let name = name
		.map(str::to_string)
		.unwrap_or_else(|| real.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
	if !valid_name(&name) {
		return Err(format!(
			"\"{name}\" is not a usable folder name; give one with --name (letters, digits, . _ -)"
		));
	}
	for f in &c.folders {
		if f.name == name {
			return Err(format!("a folder named \"{name}\" is already allowed"));
		}
		let other = PathBuf::from(&f.path);
		if within(&real, &other) || within(&other, &real) {
			return Err(format!("{} overlaps the allowed folder \"{}\"", real.display(), f.name));
		}
	}
	let folder = Folder {
		name,
		path: real.to_string_lossy().into_owned(),
		net,
		confirm,
	};
	c.folders.push(folder.clone());
	Ok(folder)
}
