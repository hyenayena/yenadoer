//! audit.log: one JSON line per event, metadata only (never contents, output or keys); 0600, rotated at 10 MiB, 3 kept.

use serde_json::{Map, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const ROTATE_AT: u64 = 10 * 1024 * 1024;
const KEPT: usize = 3;

pub struct Audit {
	file: Option<PathBuf>,
	lock: Mutex<()>,
	rotate_at: u64,
}

pub fn now_secs() -> u64 {
	SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Audit {
	pub fn new(dir: Option<PathBuf>) -> Audit {
		Audit::with_limit(dir, ROTATE_AT)
	}

	pub fn with_limit(dir: Option<PathBuf>, rotate_at: u64) -> Audit {
		let file = dir.and_then(|d| crate::fsutil::private_dir(&d).ok().map(|_| d.join("audit.log")));
		Audit {
			file,
			lock: Mutex::new(()),
			rotate_at,
		}
	}

	pub fn path(&self) -> Option<&PathBuf> {
		self.file.as_ref()
	}

	pub fn log(&self, event: &str, fields: Map<String, Value>) {
		let Some(file) = &self.file else { return };
		let mut entry = Map::new();
		entry.insert("ts".into(), Value::from(now_secs()));
		entry.insert("event".into(), Value::from(event));
		entry.extend(fields);
		let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
		if fs::metadata(file).map(|m| m.len() >= self.rotate_at).unwrap_or(false) {
			for i in (1..KEPT).rev() {
				let _ = fs::rename(rotated(file, i), rotated(file, i + 1));
			}
			let _ = fs::rename(file, rotated(file, 1));
		}
		let mut o = OpenOptions::new();
		o.create(true).append(true);
		#[cfg(unix)]
		{
			use std::os::unix::fs::OpenOptionsExt;
			o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
		}
		if let Ok(mut f) = o.open(file) {
			let _ = writeln!(f, "{}", Value::Object(entry));
		}
	}
}

fn rotated(file: &std::path::Path, i: usize) -> PathBuf {
	let mut s = file.as_os_str().to_owned();
	s.push(format!(".{i}"));
	PathBuf::from(s)
}

pub fn fields(pairs: &[(&str, Value)]) -> Map<String, Value> {
	pairs.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect()
}
