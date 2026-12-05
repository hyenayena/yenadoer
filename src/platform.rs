//! Per-OS places of the doer's config and state (protocol/README.md has nothing here; README.md does).

use std::path::PathBuf;

pub const APP: &str = "yenadoer";
/// The name before 0.4.0; a folder under it moves to APP the first time the new doer starts.
const OLD_APP: &str = "yena-doer";

/// Moves `<parent>/yena-doer` to `<parent>/yenadoer` when only the old one is there, so allowed folders and the key stay.
pub fn moved(dir: Option<PathBuf>) -> Option<PathBuf> {
	let dir = dir?;
	if !dir.exists() {
		if let Some(old) = dir.parent().map(|p| p.join(OLD_APP)) {
			if old.is_dir() {
				let _ = std::fs::rename(&old, &dir);
			}
		}
	}
	Some(dir)
}

pub fn home() -> Option<PathBuf> {
	let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
	std::env::var_os(var).filter(|v| !v.is_empty()).map(PathBuf::from)
}

fn env_dir(var: &str) -> Option<PathBuf> {
	std::env::var_os(var)
		.filter(|v| !v.is_empty())
		.map(PathBuf::from)
		.filter(|p| p.is_absolute())
}

pub fn config_dir() -> Option<PathBuf> {
	if cfg!(target_os = "macos") {
		home().map(|h| h.join("Library/Application Support").join(APP))
	} else if cfg!(windows) {
		env_dir("APPDATA").map(|d| d.join(APP))
	} else {
		env_dir("XDG_CONFIG_HOME")
			.or_else(|| home().map(|h| h.join(".config")))
			.map(|d| d.join(APP))
	}
}

pub fn state_dir() -> Option<PathBuf> {
	if cfg!(target_os = "macos") {
		home().map(|h| h.join("Library/Logs").join(APP))
	} else if cfg!(windows) {
		env_dir("LOCALAPPDATA").map(|d| d.join(APP))
	} else {
		env_dir("XDG_STATE_HOME")
			.or_else(|| home().map(|h| h.join(".local/state")))
			.map(|d| d.join(APP))
	}
}

#[cfg(unix)]
pub fn is_root() -> bool {
	// SAFETY: geteuid has no preconditions and cannot fail.
	unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
pub fn is_root() -> bool {
	false
}

#[cfg(unix)]
pub fn uid() -> u32 {
	// SAFETY: as above.
	unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
pub fn uid() -> u32 {
	0
}

/// Holds `run.lock` in the config folder for as long as the doer runs, so a second doer with the same pairing
/// refuses to start instead of the two pushing each other off Yena in turn. The lock goes with the process.
#[cfg(unix)]
pub fn single(dir: &std::path::Path) -> Result<std::fs::File, String> {
	use std::io::{Read, Seek, Write};
	use std::os::unix::fs::OpenOptionsExt;
	use std::os::unix::io::AsRawFd;
	std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
	let mut f = std::fs::OpenOptions::new()
		.mode(0o600)
		.read(true)
		.write(true)
		.create(true)
		.truncate(false)
		.open(dir.join("run.lock"))
		.map_err(|e| format!("cannot open the run lock: {e}"))?;
	if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
		let mut pid = String::new();
		let _ = f.read_to_string(&mut pid);
		let pid = pid.trim();
		let who = if pid.chars().all(|c| c.is_ascii_digit()) && !pid.is_empty() {
			format!(" (pid {pid})")
		} else {
			String::new()
		};
		return Err(format!(
			"another yenadoer is already running{who}; two would push each other off Yena"
		));
	}
	let _ = f.set_len(0);
	let _ = f.rewind();
	let _ = write!(f, "{}", std::process::id());
	Ok(f)
}

/// Windows: `run.lock` opened with no sharing; a second open fails while this process lives.
#[cfg(windows)]
pub fn single(dir: &std::path::Path) -> Result<std::fs::File, String> {
	use std::io::Write;
	use std::os::windows::fs::OpenOptionsExt;
	const ERROR_SHARING_VIOLATION: i32 = 32;
	std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
	let mut f = std::fs::OpenOptions::new()
		.read(true)
		.write(true)
		.create(true)
		.truncate(false)
		.share_mode(0)
		.open(dir.join("run.lock"))
		.map_err(|e| {
			if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
				"another yenadoer is already running; two would push each other off Yena".to_string()
			} else {
				format!("cannot open the run lock: {e}")
			}
		})?;
	let _ = f.set_len(0);
	let _ = write!(f, "{}", std::process::id());
	Ok(f)
}
