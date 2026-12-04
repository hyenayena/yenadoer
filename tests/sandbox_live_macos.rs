#![cfg(target_os = "macos")]
mod common;
use common::TempDir;
use std::path::PathBuf;
use std::process::Command;
use yenadoer::sandbox::{CommandSpec, Sandbox};

fn spec(t: &TempDir, command: &str) -> CommandSpec {
	let home = t.path().join("home");
	let folder = home.join("proj");
	let tmp = t.path().join("tmp");
	for d in [&folder, &tmp, &home.join(".ssh")] {
		std::fs::create_dir_all(d).unwrap();
	}
	std::fs::write(home.join(".ssh/id_ed25519"), "PRIVATE").unwrap();
	std::fs::write(home.join("notes.txt"), "home file").unwrap();
	CommandSpec {
		folder,
		tmp,
		home: home.clone(),
		net: false,
		autorun_writable: false,
		secret_dirs: vec![home.join(".ssh")],
		rule_masks: vec![],
		write_denies: vec![],
		rules: vec![],
		command: command.into(),
	}
}

fn run(s: &CommandSpec) -> (i32, String) {
	let mut c: Command = Sandbox::Seatbelt.command(s).unwrap();
	let out = c.output().unwrap();
	(
		out.status.code().unwrap_or(-1),
		String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr),
	)
}

#[test]
fn writes_stay_in_the_folder_and_tmp() {
	let t = TempDir::new("sb-write");
	let s = spec(&t, "echo in > inside.txt && echo t > \"$TMPDIR/x\" && cat inside.txt");
	let (code, out) = run(&s);
	assert_eq!(code, 0, "{out}");
	assert!(s.folder.join("inside.txt").exists());
	let outside: PathBuf = t.path().join("outside.txt");
	let s = spec(&t, &format!("echo x > '{}'", outside.display()));
	assert_ne!(run(&s).0, 0);
	assert!(!outside.exists());
}

#[test]
fn home_and_secrets_are_hidden_but_the_system_is_readable() {
	let t = TempDir::new("sb-read");
	let s = spec(&t, "cat \"$HOME/.ssh/id_ed25519\"");
	let (code, out) = run(&s);
	assert_ne!(code, 0, "{out}");
	assert!(!out.contains("PRIVATE"));
	let s = spec(&t, "cat \"$HOME/notes.txt\"");
	assert_ne!(run(&s).0, 0, "the rest of home is hidden too");
	let s = spec(&t, "ls /usr/bin >/dev/null && echo ok");
	assert_eq!(run(&s), (0, "ok\n".into()));
}

#[test]
fn network_is_off_without_net() {
	let t = TempDir::new("sb-net");
	let s = spec(&t, "/usr/bin/nc -z -G 2 1.1.1.1 443 && echo open");
	let (code, out) = run(&s);
	assert!(code != 0 && !out.contains("open"), "{out}");
}

#[test]
fn autorun_and_protected_files_need_autorun_or_stay_closed() {
	let t = TempDir::new("sb-autorun");
	let s = spec(&t, "echo '{}' > package.json");
	assert_ne!(run(&s).0, 0);
	assert!(!s.folder.join("package.json").exists());
	let mut s = spec(
		&t,
		"echo '{}' > package.json && mkdir -p .git/hooks; echo x > .git/hooks/pre-commit",
	);
	s.autorun_writable = true;
	let (_code, _out) = run(&s);
	assert!(s.folder.join("package.json").exists(), "lifted with autorun");
	assert!(!s.folder.join(".git/hooks/pre-commit").exists(), "git hooks stay closed even then");
	let s = spec(&t, "echo x > .YENARULES");
	assert_ne!(run(&s).0, 0, "case-insensitive");
}

#[test]
fn network_works_with_net() {
	let t = TempDir::new("sb-net-on");
	let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
	let port = l.local_addr().unwrap().port();
	let mut s = spec(&t, &format!("/usr/bin/nc -z -G 2 127.0.0.1 {port} && echo open"));
	assert_ne!(run(&s).0, 0, "closed without net");
	s.net = true;
	let (code, out) = run(&s);
	assert_eq!(code, 0, "{out}");
	assert!(out.starts_with("open"), "{out}");
}
