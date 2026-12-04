//! Private files: dirs 0700 owned by the user and never symlinks; files written through a fresh temp file, fsync, rename.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

pub fn private_dir(dir: &Path) -> io::Result<()> {
	match fs::symlink_metadata(dir) {
		Ok(m) => {
			if m.file_type().is_symlink() || !m.is_dir() {
				return Err(io::Error::other(format!("{} is not a plain folder", dir.display())));
			}
			check_owner(&m, dir)?;
		}
		Err(e) if e.kind() == io::ErrorKind::NotFound => {
			fs::create_dir_all(dir)?;
		}
		Err(e) => return Err(e),
	}
	set_mode(dir, 0o700)
}

#[cfg(unix)]
fn check_owner(m: &fs::Metadata, p: &Path) -> io::Result<()> {
	use std::os::unix::fs::MetadataExt;
	if m.uid() != crate::platform::uid() {
		return Err(io::Error::new(
			io::ErrorKind::PermissionDenied,
			format!("{} belongs to another user", p.display()),
		));
	}
	Ok(())
}

#[cfg(not(unix))]
fn check_owner(_m: &fs::Metadata, _p: &Path) -> io::Result<()> {
	Ok(())
}

#[cfg(unix)]
pub fn set_mode(p: &Path, mode: u32) -> io::Result<()> {
	use std::os::unix::fs::PermissionsExt;
	fs::set_permissions(p, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
pub fn set_mode(_p: &Path, _mode: u32) -> io::Result<()> {
	Ok(())
}

pub fn random_hex(n: usize) -> String {
	let mut b = vec![0u8; n];
	getrandom::getrandom(&mut b).expect("random bytes");
	b.iter().map(|x| format!("{x:02x}")).collect()
}

fn create_new(p: &Path, mode: u32) -> io::Result<File> {
	let mut o = OpenOptions::new();
	o.write(true).create_new(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		o.mode(mode).custom_flags(libc::O_NOFOLLOW);
	}
	let _ = mode;
	o.open(p)
}

/// Writes `bytes` to `file` atomically with `mode`.
pub fn write_private(file: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
	let dir = file.parent().ok_or_else(|| io::Error::other("no parent folder"))?;
	let tmp = dir.join(format!(
		".{}.{}.tmp",
		file.file_name().and_then(|n| n.to_str()).unwrap_or("f"),
		random_hex(6)
	));
	let result = (|| {
		let mut f = create_new(&tmp, mode)?;
		f.write_all(bytes)?;
		f.sync_all()?;
		drop(f);
		fs::rename(&tmp, file)
	})();
	if result.is_err() {
		let _ = fs::remove_file(&tmp);
	}
	result
}

/// Reads a regular file of at most `max` bytes; a symlink is refused.
pub fn read_small(file: &Path, max: u64) -> io::Result<Option<Vec<u8>>> {
	let m = match fs::symlink_metadata(file) {
		Ok(m) => m,
		Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
		Err(e) => return Err(e),
	};
	if !m.is_file() {
		return Err(io::Error::other(format!("{} is not a regular file", file.display())));
	}
	check_owner(&m, file)?;
	if m.len() > max {
		return Err(io::Error::other(format!("{} is too large", file.display())));
	}
	let mut out = Vec::new();
	File::open(file)?.take(max + 1).read_to_end(&mut out)?;
	Ok(Some(out))
}
