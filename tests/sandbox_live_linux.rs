#![cfg(target_os = "linux")]
mod common;
use common::TempDir;
use yenadoer::guard::autorun::Snapshot;
use yenadoer::sandbox::{detect, CommandSpec, Sandbox};

fn sandbox() -> Option<Sandbox> {
	match detect() {
		Sandbox::Bwrap => Some(Sandbox::Bwrap),
		other => {
			eprintln!("skipped: {other:?} (bwrap cannot run here, e.g. nested in another sandbox)");
			None
		}
	}
}

fn spec(t: &TempDir, command: &str) -> CommandSpec {
	let home = t.path().join("home");
	let folder = t.path().join("proj");
	let tmp = t.path().join("tmp");
	for d in [&folder, &tmp, &home.join(".ssh")] {
		std::fs::create_dir_all(d).unwrap();
	}
	std::fs::write(home.join(".ssh/id_ed25519"), "PRIVATE").unwrap();
	CommandSpec {
		folder,
		tmp,
		home: home.clone(),
		secret_dirs: vec![home.join(".ssh")],
		command: command.into(),
		..Default::default()
	}
}

fn run(sb: &Sandbox, s: &CommandSpec) -> (i32, String) {
	let out = sb.command(s).unwrap().output().unwrap();
	(
		out.status.code().unwrap_or(-1),
		String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr),
	)
}

#[test]
fn bwrap_keeps_writes_in_the_folder_hides_secrets_and_the_network() {
	let Some(sb) = sandbox() else { return };
	let t = TempDir::new("bw");
	let s = spec(&t, "echo in > inside.txt && cat inside.txt");
	assert_eq!(run(&sb, &s).0, 0);
	// /tmp is a tmpfs inside the sandbox: a write there succeeds but never reaches the host.
	let outside = t.path().join("outside.txt");
	run(&sb, &spec(&t, &format!("echo x > '{}'", outside.display())));
	assert!(!outside.exists());
	// The rest of the file system is read-only: /var/tmp is writable on the host, not in the sandbox.
	let host = std::path::Path::new("/var/tmp").join(format!("yenadoer-bw-outside-{}", yenadoer::fsutil::random_hex(6)));
	let (code, out) = run(&sb, &spec(&t, &format!("echo x > '{}'", host.display())));
	assert_ne!(code, 0);
	assert!(out.contains("Read-only"), "{out}");
	assert!(!host.exists());
	let (_, out) = run(&sb, &spec(&t, "cat \"$HOME/.ssh/id_ed25519\""));
	assert!(!out.contains("PRIVATE"));
	let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
	let port = l.local_addr().unwrap().port();
	let (code, _) = run(&sb, &spec(&t, &format!("exec 3<>/dev/tcp/127.0.0.1/{port} && echo open")));
	assert_ne!(code, 0, "no network without net");
}

#[test]
fn a_new_autorun_file_is_reverted_after_the_command() {
	let Some(sb) = sandbox() else { return };
	let t = TempDir::new("bw-autorun");
	let s = spec(&t, "echo '{}' > package.json");
	let snap = Snapshot::take(&s.folder, &t.path().join("store"));
	let _ = run(&sb, &s);
	let changed = snap.compare();
	if !changed.is_empty() {
		assert!(snap.revert(&changed));
	}
	assert!(!s.folder.join("package.json").exists());
}
