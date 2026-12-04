//! The Linux sandbox (bubblewrap) argv for one bash command. Pure; the bounded scan of the folder supplies the masks.

use super::secrets::HOME_TOOLCHAINS;
use super::CommandSpec;
use std::ffi::OsString;
use std::path::Path;

pub fn argv(spec: &CommandSpec) -> Vec<OsString> {
	let mut a: Vec<OsString> = vec![];
	let mut push = |parts: &[&dyn AsRef<std::ffi::OsStr>]| {
		for p in parts {
			a.push(p.as_ref().to_os_string());
		}
	};
	push(&[&"--die-with-parent", &"--new-session", &"--unshare-all"]);
	if spec.net {
		push(&[&"--share-net"]);
	}
	push(&[
		&"--ro-bind",
		&"/",
		&"/",
		&"--dev",
		&"/dev",
		&"--proc",
		&"/proc",
		&"--tmpfs",
		&"/tmp",
	]);
	for top in ["/home", "/media", "/mnt"] {
		if Path::new(top).exists() && !spec.folder.starts_with(top) {
			push(&[&"--tmpfs", &top]);
		}
	}
	push(&[&"--tmpfs", &spec.home]);
	for t in HOME_TOOLCHAINS {
		let p = spec.home.join(t);
		if p.exists() {
			push(&[&"--ro-bind", &p, &p]);
		}
	}
	push(&[&"--bind", &spec.folder, &spec.folder, &"--bind", &spec.tmp, &spec.tmp]);
	for m in spec.secret_dirs.iter().chain(spec.rule_masks.iter()) {
		if m.is_dir() {
			push(&[&"--tmpfs", m]);
		} else if m.exists() {
			push(&[&"--ro-bind", &"/dev/null", m]);
		}
	}
	for w in &spec.write_denies {
		if w.exists() {
			push(&[&"--ro-bind", w, w]);
		}
	}
	if spec.net {
		let run_user = format!("/run/user/{}", crate::platform::uid());
		for p in [run_user.as_str(), "/run/dbus"] {
			if Path::new(p).exists() {
				push(&[&"--tmpfs", &p]);
			}
		}
		for s in ["/var/run/docker.sock", "/run/docker.sock"] {
			if Path::new(s).exists() {
				push(&[&"--ro-bind", &"/dev/null", &s]);
			}
		}
	}
	push(&[&"--chdir", &spec.folder]);
	a
}
