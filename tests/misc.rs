mod common;
use common::TempDir;
use serde_json::json;
use yenadoer::audit::{fields, Audit};
use yenadoer::confirm::clean;

#[test]
fn prompt_text_is_cleaned() {
	assert_eq!(clean("a\x1b[31mb\nc", 100), "a [31mb c");
	assert_eq!(clean(&"x".repeat(10), 5).chars().count(), 5);
}

#[test]
fn the_audit_log_rotates_and_keeps_three_files() {
	let t = TempDir::new("audit");
	let a = Audit::with_limit(Some(t.path().join("state")), 200);
	for i in 0..40 {
		a.log("call", fields(&[("op", json!("read")), ("n", json!(i))]));
	}
	let dir = t.path().join("state");
	for f in ["audit.log", "audit.log.1", "audit.log.2", "audit.log.3"] {
		assert!(dir.join(f).exists(), "{f}");
	}
	assert!(!dir.join("audit.log.4").exists());
	let line = std::fs::read_to_string(dir.join("audit.log")).unwrap();
	let first: serde_json::Value = serde_json::from_str(line.lines().next().unwrap()).unwrap();
	assert_eq!(first["event"], "call");
	assert!(first["ts"].as_u64().unwrap() > 1_700_000_000);
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		assert_eq!(
			std::fs::metadata(dir.join("audit.log")).unwrap().permissions().mode() & 0o777,
			0o600
		);
	}
}

#[test]
fn pair_ttl_takes_a_minute_to_seven_days_and_a_pending_code_is_reused_until_it_expires() {
	use yenadoer::cli::{left, parse_ttl, reusable};
	use yenadoer::config::Pending;
	assert_eq!(parse_ttl("10m"), Ok(600));
	assert_eq!(parse_ttl("12h"), Ok(43_200));
	assert_eq!(parse_ttl("7d"), Ok(604_800));
	assert_eq!(parse_ttl("90s"), Ok(90));
	for bad in ["", "30s", "8d", "10", "m", "1w", "-1h", "99999999999d"] {
		assert!(parse_ttl(bad).is_err(), "{bad:?}");
	}
	let p = Pending {
		id: "00".repeat(8),
		psk: "00".repeat(32),
		expires: 1_000,
		url: "ws://h/doer".into(),
	};
	assert!(reusable(&p, "ws://h/doer", 999));
	assert!(!reusable(&p, "ws://h/doer", 1_000), "expired");
	assert!(!reusable(&p, "ws://other/doer", 10), "another server");
	assert_eq!(left(1_000, 400), "10m");
	assert_eq!(left(200_000, 0), "2d 7h");
}

#[test]
fn console_lines_are_short_and_skip_status() {
	use yenadoer::console::call_line;
	let body = |l: Option<String>| l.map(|l| l.split_once(' ').unwrap().1.to_string());
	assert_eq!(call_line("status", "", "", "ok", 0, false), None);
	assert_eq!(
		body(call_line("read", "Projects", "yena/README.md", "ok", 12, false)).as_deref(),
		Some("read Projects/yena/README.md")
	);
	assert_eq!(
		body(call_line("read", "Projects", "", "ok", 3, false)).as_deref(),
		Some("read Projects")
	);
	assert_eq!(
		body(call_line("bash", "Projects", "npm test", "ok", 2400, false)).as_deref(),
		Some("bash Projects $ npm test 2.4s")
	);
	assert_eq!(
		body(call_line("write", "Projects", ".env", "denied", 1, false)).as_deref(),
		Some("write Projects/.env ✗ denied")
	);
	let clock = call_line("read", "P", "a", "ok", 0, false).unwrap();
	assert!(
		clock.as_bytes()[2] == b':' && clock.as_bytes()[5] == b':' && clock.as_bytes()[8] == b' ',
		"{clock}"
	);
}

#[test]
fn console_colours_only_when_asked() {
	use yenadoer::console::{call_line, paint};
	assert_eq!(paint("1", "x", false), "x");
	assert_eq!(paint("1", "x", true), "\x1b[1mx\x1b[0m");
	let l = call_line("bash", "P", "ls", "denied", 0, true).unwrap();
	assert!(l.contains("\x1b[1;35mbash\x1b[0m") && l.contains("\x1b[1;31m✗ denied"), "{l:?}");
}

#[test]
fn questions_go_to_yena_and_wait_for_its_answer() {
	use std::sync::atomic::AtomicBool;
	use std::sync::mpsc::{channel, sync_channel};
	use std::sync::Arc;
	use yenadoer::confirm::{Answer, Prompter, YenaPrompter};
	use yenadoer::ops::{Call, Out};
	use yenadoer::proto::FromDoer;
	let make = || {
		let (tx, rx) = sync_channel(8);
		let (atx, arx) = channel();
		let call = Call {
			id: "q1".into(),
			op: "read".into(),
			args: json!({}),
			cancel: Arc::new(AtomicBool::new(false)),
			data: channel().1,
			answers: arx,
			out: Out(tx),
		};
		(call, rx, atx)
	};
	let (call, rx, atx) = make();
	atx.send(true).unwrap();
	assert_eq!(YenaPrompter::default().ask(&call, "Read w/a?"), Answer::Yes);
	assert!(matches!(rx.try_recv().unwrap(), FromDoer::Event { kind, data: Some(q), .. } if kind == "ask" && q == "Read w/a?"));
	let (call, _rx, atx) = make();
	atx.send(false).unwrap();
	assert_eq!(YenaPrompter::default().ask(&call, "q"), Answer::No);
	let (call, _rx, atx) = make();
	drop(atx);
	assert_eq!(
		YenaPrompter::default().ask(&call, "q"),
		Answer::Cancelled,
		"the connection went away"
	);
	let (call, _rx, _atx) = make();
	call.cancel.store(true, std::sync::atomic::Ordering::SeqCst);
	assert_eq!(YenaPrompter::default().ask(&call, "q"), Answer::Cancelled);
}

#[test]
fn only_one_doer_runs_per_config() {
	let t = TempDir::new("lock");
	let first = yenadoer::platform::single(t.path()).unwrap();
	let e = yenadoer::platform::single(t.path()).unwrap_err();
	assert!(e.contains("already running"), "{e}");
	#[cfg(unix)]
	assert!(e.contains(&format!("pid {}", std::process::id())), "{e}");
	drop(first);
	assert!(yenadoer::platform::single(t.path()).is_ok(), "the lock goes with its holder");
}
