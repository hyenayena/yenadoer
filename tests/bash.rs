#![cfg(target_os = "macos")]
mod common;
use common::TempDir;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, sync_channel};
use std::sync::Arc;
use std::time::{Duration, Instant};
use yenadoer::audit::Audit;
use yenadoer::config::{Config, Folder, Store};
use yenadoer::confirm::{Answer, Fixed};
use yenadoer::guard::autorun::Snapshot;
use yenadoer::ops::{run, Call, Ctx, Out};
use yenadoer::proto::{ErrorCode, FromDoer};
use yenadoer::sandbox::Sandbox;

fn setup(t: &TempDir, confirm: bool, answer: Answer) -> Ctx {
	std::fs::create_dir_all(t.path().join("work")).unwrap();
	let store = Store::new(t.path().join("conf"));
	let mut c = Config::default();
	c.folders.push(Folder {
		name: "w".into(),
		path: t.path().join("work").to_string_lossy().into(),
		net: false,
		confirm,
	});
	store.save(&c).unwrap();
	Ctx {
		store: Arc::new(store),
		prompter: Arc::new(Fixed(answer)),
		audit: Arc::new(Audit::new(None)),
		sandbox: Sandbox::Seatbelt,
	}
}

fn bash(ctx: &Ctx, args: Value, cancel_after: Option<Duration>) -> (String, Result<Value, (ErrorCode, String)>) {
	let (tx, rx) = sync_channel(4096);
	let (_d, drx) = channel();
	let cancel = Arc::new(AtomicBool::new(false));
	if let Some(after) = cancel_after {
		let c = cancel.clone();
		std::thread::spawn(move || {
			std::thread::sleep(after);
			c.store(true, Ordering::SeqCst);
		});
	}
	run(
		ctx,
		Call {
			id: "b1".into(),
			op: "bash".into(),
			args,
			cancel,
			data: drx,
			answers: channel().1,
			out: Out(tx),
		},
	);
	let mut text = String::new();
	let mut last = None;
	for m in rx.try_iter() {
		match m {
			FromDoer::Event { data: Some(d), .. } => text += &d,
			FromDoer::Result { data, .. } => last = Some(Ok(data)),
			FromDoer::Error { code, message, .. } => last = Some(Err((code, message))),
			_ => {}
		}
	}
	(text, last.unwrap())
}

#[test]
fn output_exit_code_and_a_non_zero_exit_is_a_result() {
	let t = TempDir::new("bash-basic");
	let ctx = setup(&t, false, Answer::No);
	let (out, r) = bash(&ctx, json!({"folder": "w", "command": "echo hello; echo oops >&2; exit 3"}), None);
	assert!(out.contains("hello") && out.contains("oops"));
	let r = r.unwrap();
	assert_eq!((r["exit"].as_i64(), r["timedOut"].as_bool()), (Some(3), Some(false)));
	assert_eq!(
		bash(&ctx, json!({"folder": "w", "command": ""}), None).1.unwrap_err().0,
		ErrorCode::Invalid
	);
	assert_eq!(
		bash(&ctx, json!({"folder": "w", "command": "true", "timeout": 0}), None)
			.1
			.unwrap_err()
			.0,
		ErrorCode::Invalid
	);
}

#[test]
fn a_timeout_kills_the_whole_group_and_the_output_is_capped() {
	let t = TempDir::new("bash-kill");
	let ctx = setup(&t, false, Answer::No);
	let started = Instant::now();
	let (_, r) = bash(
		&ctx,
		json!({"folder": "w", "command": "(sleep 30; echo late > late.txt) & sleep 30", "timeout": 1}),
		None,
	);
	let r = r.unwrap();
	assert_eq!(r["timedOut"], true);
	assert!(started.elapsed() < Duration::from_secs(8));
	std::thread::sleep(Duration::from_millis(300));
	assert!(!t.path().join("work/late.txt").exists(), "the grandchild died with the group");
	let (out, r) = bash(
		&ctx,
		json!({"folder": "w", "command": "head -c 5000000 /dev/zero | tr '\\0' a"}),
		None,
	);
	let r = r.unwrap();
	assert_eq!(r["truncated"], true);
	assert!(r["bytes"].as_u64().unwrap() <= 4 * 1024 * 1024);
	assert!(out.len() <= 4 * 1024 * 1024);
	let (_, r) = bash(
		&ctx,
		json!({"folder": "w", "command": "sleep 20"}),
		Some(Duration::from_millis(300)),
	);
	assert_eq!(r.unwrap_err().0, ErrorCode::Cancelled);
}

#[test]
fn confirm_mode_and_autorun_ask_the_machine() {
	let t = TempDir::new("bash-confirm");
	let ctx = setup(&t, true, Answer::No);
	assert_eq!(
		bash(&ctx, json!({"folder": "w", "command": "true"}), None).1.unwrap_err().0,
		ErrorCode::Refused
	);
	let ctx = setup(&t, false, Answer::Yes);
	let r = bash(
		&ctx,
		json!({"folder": "w", "command": "echo '{}' > package.json", "autorun": true}),
		None,
	)
	.1
	.unwrap();
	assert_eq!(r["exit"], 0);
	assert_eq!(r["autorun"]["changed"], json!(["package.json"]));
	assert_eq!(r["autorun"]["reverted"], false, "kept when autorun was allowed");
	let r = bash(&ctx, json!({"folder": "w", "command": "echo x > package.json"}), None)
		.1
		.unwrap();
	assert_ne!(r["exit"], 0, "denied by the sandbox without autorun");
}

#[test]
fn a_snapshot_reverts_changed_new_and_deleted_autorun_files() {
	let t = TempDir::new("snap");
	let root = t.path().join("p");
	t.put("p/package.json", "{\"a\":1}");
	t.put("p/Makefile", "all:");
	t.put("p/src/main.rs", "fn main(){}");
	let snap = Snapshot::take(&root, &t.path().join("store"));
	std::fs::write(root.join("package.json"), "{\"evil\":1}").unwrap();
	std::fs::remove_file(root.join("Makefile")).unwrap();
	std::fs::write(root.join("build.rs"), "fn main(){}").unwrap();
	std::fs::write(root.join("src/main.rs"), "changed").unwrap();
	let changed = snap.compare();
	assert_eq!(changed, ["Makefile", "build.rs", "package.json"]);
	assert!(snap.revert(&changed));
	assert_eq!(std::fs::read_to_string(root.join("package.json")).unwrap(), "{\"a\":1}");
	assert_eq!(std::fs::read_to_string(root.join("Makefile")).unwrap(), "all:");
	assert!(!root.join("build.rs").exists());
	assert_eq!(
		std::fs::read_to_string(root.join("src/main.rs")).unwrap(),
		"changed",
		"other files are not touched"
	);
}

#[test]
fn a_snapshot_never_sees_closed_folders_as_new_and_never_deletes_folders() {
	let t = TempDir::new("snap-closed");
	let root = t.path().join("p");
	t.put("p/.yenarules", "[deny read]\n.tools\n");
	t.put("p/.tools/idf/CMakeLists.txt", "x");
	t.put("p/.tools/idf/.github/workflows/a.yml", "x");
	t.put("p/.github/workflows/ci.yml", "x");
	let snap = Snapshot::take(&root, &t.path().join("store"));
	assert_eq!(snap.compare(), Vec::<String>::new(), "a closed folder is skipped both times");
	t.put("p/.github/new/b.yml", "new");
	t.put("p/.github/new/keep.txt", "not autorun? still inside an autorun dir");
	let changed = snap.compare();
	assert_eq!(changed, [".github/new", ".github/new/b.yml", ".github/new/keep.txt"]);
	snap.revert(&changed);
	assert!(root.join(".github/workflows/ci.yml").exists(), "the old workflow stays");
	assert!(root.join(".tools/idf/CMakeLists.txt").exists() && root.join(".tools/idf/.github/workflows/a.yml").exists());
}

#[test]
fn a_cut_snapshot_reports_no_new_files_and_deletes_nothing() {
	let t = TempDir::new("snap-cut");
	let root = t.path().join("p");
	for i in 0..20_050 {
		t.put(&format!("p/many/{i}/f"), "");
	}
	t.put("p/Makefile", "all:");
	let snap = Snapshot::take(&root, &t.path().join("store"));
	assert!(snap.truncated);
	t.put("p/zz/CMakeLists.txt", "x");
	let changed = snap.compare();
	assert!(!changed.contains(&"zz/CMakeLists.txt".to_string()), "{changed:?}");
	snap.revert(&changed);
	assert!(root.join("zz/CMakeLists.txt").exists());
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_applies_yenarules_to_existing_and_new_paths_and_keeps_secrets_unwritable() {
	let t = TempDir::new("bash-rules");
	let ctx = setup(&t, false, Answer::No);
	t.put(
		"work/.yenarules",
		"[deny read]\nclosed/\n!closed/open.txt\n[deny write]\nro.txt\n[ask write]\nscripts/\n",
	);
	t.put("work/closed/a.txt", "secret");
	t.put("work/closed/open.txt", "fine");
	t.put("work/ro.txt", "read only");
	t.put("work/scripts/run.sh", "echo");
	t.put("work/sub/.yenarules", "[deny read]\n*.key\n");
	t.put("work/sub/x.key", "k");
	t.put("work/.env", "SECRET=1");
	let run = |cmd: &str| {
		let (out, r) = bash(&ctx, json!({"folder": "w", "command": cmd}), None);
		(r.unwrap()["exit"].as_i64().unwrap(), out)
	};
	assert_ne!(run("cat closed/a.txt").0, 0, "deny read");
	assert_eq!(run("cat closed/open.txt"), (0, "fine".into()), "a ! exception");
	assert_ne!(run("echo x > closed/new.txt").0, 0, "a new file in a closed folder");
	assert!(!t.path().join("work/closed/new.txt").exists());
	assert_eq!(run("cat ro.txt").0, 0);
	assert_ne!(run("echo x > ro.txt").0, 0, "deny write");
	assert_ne!(run("echo x > scripts/new.sh").0, 0, "ask write is closed in bash");
	assert_ne!(run("cat sub/x.key").0, 0, "a nested .yenarules");
	assert_ne!(run("echo x > sub/new.key").0, 0);
	assert_ne!(run("echo x >> .env").0, 0, "a secret file stays unwritable");
	assert_eq!(std::fs::read_to_string(t.path().join("work/.env")).unwrap(), "SECRET=1");
	assert_eq!(
		run("echo ok > free.txt && cat free.txt"),
		(0, "ok\n".into()),
		"the rest of the folder is open"
	);
	let (_, r) = bash(&ctx, json!({"folder": "w", "command": "true"}), None);
	assert!(r.is_ok(), "no question without --net or --confirm");
}

#[cfg(target_os = "macos")]
#[test]
fn a_pattern_seatbelt_cannot_write_refuses_the_command() {
	let t = TempDir::new("bash-badpat");
	let ctx = setup(&t, false, Answer::Yes);
	t.put("work/.yenarules", "[deny read]\nx[\\\\]y\n");
	let (_, r) = bash(&ctx, json!({"folder": "w", "command": "true"}), None);
	let e = r.unwrap_err();
	assert_eq!(e.0, ErrorCode::Refused, "{e:?}");
	assert!(e.1.contains("cannot apply"), "{e:?}");
}
