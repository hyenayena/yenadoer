pub mod bwrap;
pub mod env;
pub mod seatbelt;
pub mod secrets;

use std::path::{Path, PathBuf};
use std::process::Command;

/// How bash runs on this machine; decided once at start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sandbox {
	Seatbelt,
	Bwrap,
	Unavailable(String),
}

impl Sandbox {
	pub fn name(&self) -> &'static str {
		match self {
			Sandbox::Seatbelt => "seatbelt",
			Sandbox::Bwrap => "bwrap",
			Sandbox::Unavailable(_) => "unavailable",
		}
	}
}

/// What one sandboxed bash command may touch.
#[derive(Debug, Clone, Default)]
pub struct CommandSpec {
	pub folder: PathBuf,
	pub tmp: PathBuf,
	pub home: PathBuf,
	pub net: bool,
	pub autorun_writable: bool,
	/// Hidden completely: the home secret dirs and the doer's own dirs.
	pub secret_dirs: Vec<PathBuf>,
	/// Hidden completely: secret-named and deny-read files found in the folder.
	pub rule_masks: Vec<PathBuf>,
	/// Never written: write-protected, deny-write and ask-write paths found in the folder (and autorun ones unless lifted).
	pub write_denies: Vec<PathBuf>,
	/// Seatbelt only: every `.yenarules` of the folder as path regexes, for files that exist and that do not yet.
	pub rules: Vec<crate::rules::SbplRule>,
	pub command: String,
}

pub const MASKS_MAX: usize = 2000;

/// Picks the sandbox for bash on this machine once at start.
pub fn detect() -> Sandbox {
	if cfg!(windows) {
		return Sandbox::Unavailable("bash is not supported on Windows hosts yet".into());
	}
	if cfg!(target_os = "macos") {
		return if Path::new("/usr/bin/sandbox-exec").exists() {
			Sandbox::Seatbelt
		} else {
			Sandbox::Unavailable("/usr/bin/sandbox-exec is missing".into())
		};
	}
	let Some(bwrap) = bwrap_path() else {
		return Sandbox::Unavailable("bubblewrap (bwrap) is not installed".into());
	};
	let probe = Command::new(bwrap)
		.args(["--ro-bind", "/", "/", "true"])
		.stdout(std::process::Stdio::null())
		.stderr(std::process::Stdio::null())
		.status();
	match probe {
		Ok(s) if s.success() => Sandbox::Bwrap,
		_ => Sandbox::Unavailable("bwrap cannot create a sandbox here (user namespaces off?)".into()),
	}
}

fn bwrap_path() -> Option<PathBuf> {
	let fixed = PathBuf::from("/usr/bin/bwrap");
	if fixed.exists() {
		return Some(fixed);
	}
	std::env::var_os("PATH").and_then(|p| {
		std::env::split_paths(&p)
			.map(|d| d.join("bwrap"))
			.find(|c| c.is_file() && c.is_absolute())
	})
}

impl Sandbox {
	/// The process that runs `spec.command` inside this sandbox.
	pub fn command(&self, spec: &CommandSpec) -> Result<Command, String> {
		if spec.secret_dirs.len() + spec.rule_masks.len() + spec.write_denies.len() > MASKS_MAX {
			return Err(format!("more than {MASKS_MAX} protected paths in the folder"));
		}
		let (sh, sh_args) = env::shell();
		let mut cmd = match self {
			Sandbox::Seatbelt => {
				let (profile, params) = seatbelt::profile(spec);
				let mut c = Command::new("/usr/bin/sandbox-exec");
				c.arg("-p").arg(profile);
				for (k, v) in params {
					c.arg("-D").arg(format!("{k}={v}"));
				}
				c.arg(sh).args(&sh_args).arg(&spec.command);
				c
			}
			Sandbox::Bwrap => {
				let mut c = Command::new(bwrap_path().ok_or("bwrap is gone")?);
				c.args(bwrap::argv(spec)).arg(sh).args(&sh_args).arg(&spec.command);
				c
			}
			Sandbox::Unavailable(why) => return Err(why.clone()),
		};
		env::apply(&mut cmd, &spec.tmp);
		cmd.current_dir(&spec.folder);
		Ok(cmd)
	}
}
