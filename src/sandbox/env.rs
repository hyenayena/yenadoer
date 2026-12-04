//! The environment of a bash command: cleared, then a short allow list and the command's own temp dirs.

use std::path::Path;
use std::process::Command;

const PASSED: &[&str] = &["PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TZ"];

pub fn apply(cmd: &mut Command, tmp: &Path) {
	cmd.env_clear();
	for k in PASSED {
		if let Some(v) = std::env::var_os(k) {
			cmd.env(k, v);
		}
	}
	cmd.env("TERM", "dumb")
		.env("SHELL", "/bin/sh")
		.env("TMPDIR", tmp)
		.env("YENADOER", "1");
	cmd.env("XDG_CACHE_HOME", tmp.join("cache"))
		.env("PIP_CACHE_DIR", tmp.join("pip"))
		.env("npm_config_cache", tmp.join("npm"));
}

/// bash without profiles when it exists, else sh.
pub fn shell() -> (&'static str, Vec<&'static str>) {
	if Path::new("/bin/bash").exists() {
		("/bin/bash", vec!["--noprofile", "--norc", "-c"])
	} else {
		("/bin/sh", vec!["-c"])
	}
}
