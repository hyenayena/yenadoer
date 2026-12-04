#![allow(dead_code)]
use std::fs;
use std::path::{Path, PathBuf};

pub struct TempDir(pub PathBuf);

impl TempDir {
	pub fn new(tag: &str) -> TempDir {
		let base = fs::canonicalize(std::env::temp_dir()).unwrap();
		let dir = base.join(format!("yenadoer-test-{tag}-{}", yenadoer::fsutil::random_hex(6)));
		fs::create_dir_all(&dir).unwrap();
		TempDir(dir)
	}
	pub fn path(&self) -> &Path {
		&self.0
	}
	pub fn put(&self, rel: &str, text: &str) -> PathBuf {
		let p = self.0.join(rel);
		fs::create_dir_all(p.parent().unwrap()).unwrap();
		fs::write(&p, text).unwrap();
		p
	}
}

impl Drop for TempDir {
	fn drop(&mut self) {
		let _ = fs::remove_dir_all(&self.0);
	}
}
