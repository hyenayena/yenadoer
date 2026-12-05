mod common;
use base64::Engine;
use common::TempDir;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{channel, sync_channel, Receiver};
use std::sync::Arc;
use yenadoer::audit::Audit;
use yenadoer::config::{Config, Folder, Store};
use yenadoer::confirm::{Answer, Fixed};
use yenadoer::ops::{run, Call, Chunk, Ctx, Out};
use yenadoer::proto::{ErrorCode, FromDoer};
use yenadoer::sandbox::Sandbox;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn setup(tag: &str, answer: Answer) -> (TempDir, Ctx) {
	let t = TempDir::new(tag);
	std::fs::create_dir_all(t.path().join("work")).unwrap();
	let store = Store::new(t.path().join("conf"));
	let mut c = Config::default();
	c.folders.push(Folder {
		name: "w".into(),
		path: t.path().join("work").to_string_lossy().into(),
		net: false,
		confirm: false,
	});
	store.save(&c).unwrap();
	let ctx = Ctx {
		store: Arc::new(store),
		prompter: Arc::new(Fixed(answer)),
		audit: Arc::new(Audit::new(Some(t.path().join("state")))),
		sandbox: Sandbox::Unavailable("tests".into()),
	};
	(t, ctx)
}

fn call(ctx: &Ctx, op: &str, args: Value, chunks: Vec<Chunk>) -> (Vec<FromDoer>, Result<Value, (ErrorCode, String)>) {
	let (tx, rx) = sync_channel(4096);
	let (dtx, drx) = channel();
	for c in chunks {
		dtx.send(c).unwrap();
	}
	run(
		ctx,
		Call {
			id: "c1".into(),
			op: op.into(),
			args,
			cancel: Arc::new(AtomicBool::new(false)),
			data: drx,
			answers: channel().1,
			out: Out(tx),
		},
	);
	let mut msgs: Vec<FromDoer> = Receiver::try_iter(&rx).collect();
	let last = msgs.pop().unwrap();
	let r = match last {
		FromDoer::Result { data, .. } => Ok(data),
		FromDoer::Error { code, message, .. } => Err((code, message)),
		other => panic!("unexpected {other:?}"),
	};
	(msgs, r)
}

fn upload(ctx: &Ctx, path: &str, mode: &str, body: &[u8], extra: Value) -> Result<Value, (ErrorCode, String)> {
	let mut args = json!({"folder": "w", "path": path, "size": body.len(), "sha256": format!("{:x}", Sha256::digest(body)), "mode": mode});
	if let Value::Object(e) = extra {
		args.as_object_mut().unwrap().extend(e);
	}
	let chunks = vec![
		Chunk {
			seq: 0,
			bytes: body[..body.len() / 2].to_vec(),
			last: false,
		},
		Chunk {
			seq: 1,
			bytes: body[body.len() / 2..].to_vec(),
			last: true,
		},
	];
	call(ctx, "write", args, chunks).1
}

#[test]
fn status_lists_folders_and_limits() {
	let (_t, ctx) = setup("st", Answer::No);
	let (_, r) = call(&ctx, "status", json!({}), vec![]);
	let r = r.unwrap();
	assert_eq!(r["folders"], json!([{"name": "w", "net": false, "confirm": false}]));
	assert_eq!(r["bash"], "unavailable");
	assert_eq!(call(&ctx, "status", json!({"x": 1}), vec![]).1.unwrap_err().0, ErrorCode::Invalid);
	assert_eq!(call(&ctx, "nope", json!({}), vec![]).1.unwrap_err().0, ErrorCode::UnknownOp);
}

#[test]
fn list_is_gone_and_paths_are_checked() {
	let (_t, ctx) = setup("ls", Answer::No);
	assert_eq!(
		call(&ctx, "list", json!({"folder": "w", "path": ""}), vec![]).1.unwrap_err().0,
		ErrorCode::UnknownOp,
		"bash ls lists"
	);
	assert_eq!(
		call(&ctx, "read", json!({"folder": "nope", "path": "a"}), vec![]).1.unwrap_err().0,
		ErrorCode::NotFound
	);
	assert_eq!(
		call(&ctx, "read", json!({"folder": "w", "path": "../a"}), vec![]).1.unwrap_err().0,
		ErrorCode::Invalid
	);
}

#[test]
fn read_streams_chunks_with_a_hash_and_honours_rules() {
	let (t, ctx) = setup("rd", Answer::No);
	let body: Vec<u8> = (0..80_000u32).map(|i| (i % 251) as u8).collect();
	std::fs::write(t.path().join("work/big.bin"), &body).unwrap();
	let (msgs, r) = call(&ctx, "read", json!({"folder": "w", "path": "big.bin"}), vec![]);
	let r = r.unwrap();
	let mut got = vec![];
	for m in &msgs {
		if let FromDoer::Data { b64, .. } = m {
			got.extend(B64.decode(b64).unwrap());
		}
	}
	assert_eq!(msgs.len(), 3, "32 KiB chunks");
	assert_eq!(got, body);
	assert_eq!(r["sha256"], format!("{:x}", Sha256::digest(&body)));
	assert_eq!(r["eof"], true);
	let r = call(
		&ctx,
		"read",
		json!({"folder": "w", "path": "big.bin", "offset": 100, "length": 10}),
		vec![],
	)
	.1
	.unwrap();
	assert_eq!((r["bytes"].as_u64(), r["eof"].as_bool()), (Some(10), Some(false)));
	t.put("work/.yenarules", "[ask read]\nbig.bin\n");
	let (_, r) = call(&ctx, "read", json!({"folder": "w", "path": "big.bin"}), vec![]);
	assert_eq!(r.unwrap_err().0, ErrorCode::Refused, "ask read asks and the user said no");
	t.put("work/.env", "SECRET=1");
	assert_eq!(
		call(&ctx, "read", json!({"folder": "w", "path": ".env"}), vec![]).1.unwrap_err().0,
		ErrorCode::Denied
	);
}

#[test]
fn write_is_atomic_checked_and_keeps_the_mode() {
	let (t, ctx) = setup("wr", Answer::No);
	assert_eq!(
		upload(&ctx, "new.txt", "create", b"hello world", json!({})).unwrap(),
		json!({"size": 11, "created": true})
	);
	assert_eq!(std::fs::read(t.path().join("work/new.txt")).unwrap(), b"hello world");
	assert_eq!(
		upload(&ctx, "new.txt", "create", b"again", json!({})).unwrap_err().0,
		ErrorCode::Exists
	);
	assert_eq!(
		upload(&ctx, "missing.txt", "replace", b"x", json!({})).unwrap_err().0,
		ErrorCode::NotFound
	);
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		std::fs::set_permissions(t.path().join("work/new.txt"), std::fs::Permissions::from_mode(0o750)).unwrap();
		upload(&ctx, "new.txt", "replace", b"replaced", json!({})).unwrap();
		assert_eq!(
			std::fs::metadata(t.path().join("work/new.txt")).unwrap().permissions().mode() & 0o777,
			0o750
		);
	}
	assert_eq!(
		upload(&ctx, "a/b/c.txt", "any", b"deep", json!({})).unwrap_err().0,
		ErrorCode::NotFound
	);
	upload(&ctx, "a/b/c.txt", "any", b"deep", json!({"mkdirs": true})).unwrap();
	let mut args = json!({"folder": "w", "path": "bad.txt", "size": 3, "sha256": "00", "mode": "any"});
	assert_eq!(
		call(
			&ctx,
			"write",
			args.take(),
			vec![Chunk {
				seq: 0,
				bytes: b"abc".to_vec(),
				last: true
			}]
		)
		.1
		.unwrap_err()
		.0,
		ErrorCode::Invalid
	);
	assert!(!t.path().join("work/bad.txt").exists(), "a hash mismatch writes nothing");
	assert_eq!(upload(&ctx, ".yenarules", "any", b"x", json!({})).unwrap_err().0, ErrorCode::Denied);
	assert_eq!(
		upload(&ctx, ".git/hooks/pre-commit", "any", b"x", json!({"mkdirs": true}))
			.unwrap_err()
			.0,
		ErrorCode::Denied
	);
	assert_eq!(
		upload(&ctx, "package.json", "any", b"{}", json!({})).unwrap_err().0,
		ErrorCode::Refused,
		"autorun files prompt"
	);
	let leftovers = std::fs::read_dir(t.path().join("work"))
		.unwrap()
		.filter_map(Result::ok)
		.filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
		.count();
	assert_eq!(leftovers, 0);
}

#[test]
fn a_yes_on_the_machine_lets_an_autorun_write_through() {
	let (t, ctx) = setup("wr-yes", Answer::Yes);
	upload(&ctx, "package.json", "any", b"{}", json!({})).unwrap();
	assert!(t.path().join("work/package.json").exists());
	let log = std::fs::read_to_string(t.path().join("state/audit.log")).unwrap();
	assert!(log.contains("\"op\":\"write\"") && !log.contains("{}\\n"), "metadata only");
}

#[test]
fn a_closed_folder_answers_closed_for_missing_names_too() {
	let (t, ctx) = setup("closed-missing", Answer::No);
	t.put("work/.yenarules", "[deny read]\n.secret-tools\n[deny write]\nlocked/\n");
	t.put("work/.secret-tools/real.txt", "x");
	t.put("work/locked/a.txt", "x");
	for path in [
		".secret-tools/real.txt",
		".secret-tools/nothing.txt",
		".secret-tools/no/such/dir.txt",
	] {
		let r = call(&ctx, "read", json!({"folder": "w", "path": path}), vec![]).1;
		assert_eq!(r.unwrap_err().0, ErrorCode::Denied, "read {path}");
	}
	assert_eq!(
		upload(&ctx, "locked/new.txt", "create", b"x", json!({})).unwrap_err().0,
		ErrorCode::Denied
	);
	assert_eq!(
		upload(&ctx, "locked/sub/new.txt", "create", b"x", json!({"mkdirs": true}))
			.unwrap_err()
			.0,
		ErrorCode::Denied
	);
	let r = call(&ctx, "read", json!({"folder": "w", "path": "open/nothing.txt"}), vec![]).1;
	assert_eq!(
		r.unwrap_err().0,
		ErrorCode::NotFound,
		"outside closed paths a missing file is just missing"
	);
}
