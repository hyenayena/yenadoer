//! Paths inside an allowed folder: relative, `/`-separated, resolved without leaving the folder's real path.

use crate::limits::PATH_MAX;
use crate::proto::ErrorCode;
use crate::sandbox::secrets::{is_secret_name, is_write_protected};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
	Read,
	Write,
	List,
}

pub type PathResult<T> = Result<T, (ErrorCode, String)>;

fn denied<T>(why: &str) -> PathResult<T> {
	Err((ErrorCode::Denied, why.to_string()))
}

pub fn check_rel(rel: &str) -> PathResult<Vec<&str>> {
	if rel.len() > PATH_MAX || rel.contains('\0') || (cfg!(windows) && rel.contains('\\')) || rel.starts_with('/') {
		return Err((ErrorCode::Invalid, "the path must be relative to the folder".into()));
	}
	if rel.is_empty() {
		return Ok(vec![]);
	}
	let segs: Vec<&str> = rel.split('/').collect();
	if segs.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
		return Err((ErrorCode::Invalid, "empty, \".\" and \"..\" path segments are not allowed".into()));
	}
	Ok(segs)
}

fn within(child: &Path, dir: &Path) -> bool {
	child == dir || child.starts_with(dir)
}

/// The real path of `rel` inside `root` for the given access; never through a symlink out of the folder.
pub fn resolve(root: &Path, rel: &str, access: Access) -> PathResult<PathBuf> {
	let segs = check_rel(rel)?;
	if segs.iter().any(|s| is_secret_name(s)) {
		return denied("that path holds secrets");
	}
	if access == Access::Write && is_write_protected(&segs) {
		return denied("that file is changed only by the person at the machine");
	}
	let root = fs::canonicalize(root).map_err(|_| (ErrorCode::NotFound, "the folder is gone".to_string()))?;
	let mut cur = root.clone();
	for (i, seg) in segs.iter().enumerate() {
		let last = i + 1 == segs.len();
		cur.push(seg);
		let meta = match fs::symlink_metadata(&cur) {
			Ok(m) => m,
			Err(_) if last && access == Access::Write => return Ok(cur),
			Err(_) => return Err((ErrorCode::NotFound, "no such file or folder".into())),
		};
		if meta.file_type().is_symlink() {
			if last && access == Access::Write {
				return denied("the doer never writes through a symlink");
			}
			let real = fs::canonicalize(&cur).map_err(|_| (ErrorCode::NotFound, "a broken symlink".to_string()))?;
			if !within(&real, &root) {
				return denied("that path leads outside the folder");
			}
			if real.components().any(|c| is_secret_name(&c.as_os_str().to_string_lossy())) {
				return denied("that path holds secrets");
			}
			cur = real;
		} else if !last && !meta.is_dir() {
			return Err((ErrorCode::NotFound, "no such file or folder".into()));
		}
	}
	if access != Access::List || !segs.is_empty() {
		if let Ok(m) = fs::metadata(&cur) {
			let ft = m.file_type();
			if !(ft.is_file() || ft.is_dir()) {
				return denied("fifos, sockets and devices are not opened");
			}
		}
	}
	Ok(cur)
}
