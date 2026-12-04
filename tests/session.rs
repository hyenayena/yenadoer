mod common;
use common::TempDir;
use serde_json::{json, Value};
use snow::Builder;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;
use tungstenite::{Message, WebSocket};
use yenadoer::audit::Audit;
use yenadoer::code::Pairing;
use yenadoer::config::{hex, Config, Folder, Key, Store};
use yenadoer::confirm::{Answer, Fixed};
use yenadoer::noise::{self, Transport};
use yenadoer::ops::Ctx;
use yenadoer::reconnect::{self, Dialer, EXIT_REJECTED};
use yenadoer::sandbox::Sandbox;
use yenadoer::session::{self, Mode, Outcome};

struct Yena {
	listener: TcpListener,
	private: [u8; 32],
	public: [u8; 32],
}

impl Yena {
	fn new() -> Yena {
		let (private, public) = noise::generate_keypair().unwrap();
		Yena {
			listener: TcpListener::bind("127.0.0.1:0").unwrap(),
			private,
			public,
		}
	}
	fn url(&self) -> String {
		format!("ws://127.0.0.1:{}/doer", self.listener.local_addr().unwrap().port())
	}
}

fn bin(ws: &mut WebSocket<TcpStream>) -> Vec<u8> {
	loop {
		match ws.read().unwrap() {
			Message::Binary(b) => return b,
			Message::Close(_) => panic!("closed"),
			_ => {}
		}
	}
}

/// The yena side of a handshake; returns the socket, the transport and the doer's static key.
fn accept(y: &Yena, psk: Option<[u8; 32]>) -> (WebSocket<TcpStream>, Transport, [u8; 32]) {
	let (tcp, _) = y.listener.accept().unwrap();
	let mut ws = tungstenite::accept(tcp).unwrap();
	let hello = bin(&mut ws);
	assert_eq!(&hello[..4], b"YDO1");
	let pro = noise::prologue(&hello);
	let proto = if psk.is_some() { noise::PAIR } else { noise::CONNECT };
	let mut b = Builder::new(proto.parse().unwrap()).local_private_key(&y.private).prologue(&pro);
	if let Some(p) = &psk {
		b = b.psk(3, p);
	}
	let mut hs = b.build_responder().unwrap();
	let (mut buf, mut out) = ([0u8; 1024], [0u8; 1024]);
	while !hs.is_handshake_finished() {
		if hs.is_my_turn() {
			let n = hs.write_message(&[], &mut buf).unwrap();
			ws.send(Message::Binary(buf[..n].to_vec())).unwrap();
		} else {
			let m = bin(&mut ws);
			hs.read_message(&m, &mut out).unwrap();
		}
	}
	let doer: [u8; 32] = hs.get_remote_static().unwrap().try_into().unwrap();
	(ws, Transport::new(hs.into_transport_mode().unwrap()), doer)
}

fn send(ws: &mut WebSocket<TcpStream>, t: &mut Transport, v: Value) {
	ws.send(Message::Binary(t.encrypt(v.to_string().as_bytes()).unwrap())).unwrap();
}

fn read(ws: &mut WebSocket<TcpStream>, t: &mut Transport) -> Value {
	loop {
		let plain = t.decrypt(&bin(ws)).unwrap();
		let v: Value = serde_json::from_slice(&plain).unwrap();
		if v["t"] != "rekey" {
			return v;
		}
	}
}

fn ctx(t: &TempDir) -> Arc<Ctx> {
	std::fs::create_dir_all(t.path().join("work")).unwrap();
	t.put("work/hello.txt", "hi");
	let store = Store::new(t.path().join("conf"));
	let mut c = Config::default();
	c.folders.push(Folder {
		name: "w".into(),
		path: t.path().join("work").to_string_lossy().into(),
		net: false,
		confirm: false,
	});
	store.save(&c).unwrap();
	Arc::new(Ctx {
		store: Arc::new(store),
		prompter: Arc::new(Fixed(Answer::No)),
		audit: Arc::new(Audit::new(Some(t.path().join("state")))),
		sandbox: Sandbox::Unavailable("tests".into()),
	})
}

#[test]
fn pairs_then_connects_and_serves_calls() {
	let t = TempDir::new("sess");
	let ctx = ctx(&t);
	let key: Key = ctx.store.key_or_new().unwrap();
	let yena = Yena::new();
	let url = yena.url();
	let psk = [9u8; 32];
	let pairing = Pairing {
		doer_pub: key.public,
		psk,
		id: [1; 8],
		expires: u32::MAX,
		host: url.clone(),
	};
	let server = std::thread::spawn(move || {
		let (mut ws, mut tr, doer) = accept(&yena, Some(psk));
		let hello = read(&mut ws, &mut tr);
		assert_eq!(hello["t"], "hello");
		send(&mut ws, &mut tr, json!({"t": "welcome", "server": "0.1.0"}));
		let _ = ws.read();
		let (mut ws, mut tr, again) = accept(&yena, None);
		assert_eq!(again, doer, "connect uses the paired key");
		assert_eq!(read(&mut ws, &mut tr)["t"], "hello");
		send(&mut ws, &mut tr, json!({"t": "welcome", "server": "0.1.0"}));
		send(&mut ws, &mut tr, json!({"t": "call", "id": "c1", "op": "status", "args": {}}));
		let r = read(&mut ws, &mut tr);
		assert_eq!((r["t"].as_str(), r["id"].as_str()), (Some("result"), Some("c1")));
		assert_eq!(r["data"]["folders"][0]["name"], "w");
		ws.send(Message::Binary(tr.rekey_message().unwrap())).unwrap();
		send(
			&mut ws,
			&mut tr,
			json!({"t": "call", "id": "c2", "op": "read", "args": {"folder": "w", "path": "hello.txt"}}),
		);
		assert_eq!(read(&mut ws, &mut tr)["t"], "data");
		assert_eq!(read(&mut ws, &mut tr)["data"]["bytes"], 2);
		send(&mut ws, &mut tr, json!({"t": "call", "id": "c3", "op": "launch", "args": {}}));
		assert_eq!(read(&mut ws, &mut tr)["code"], "unknown_op");
		send(&mut ws, &mut tr, json!({"t": "cancel", "id": "nobody"}));
		match ws.read() {
			Ok(Message::Close(Some(f))) => assert_eq!(u16::from(f.code), 1002),
			other => panic!("expected a protocol close, got {other:?}"),
		}
		yena.public
	});
	let mut ws = yenadoer::ws::connect(&url).unwrap();
	let out = session::run(&mut ws, ctx.clone(), &key, Mode::Pair(pairing));
	assert!(matches!(out, Outcome::Paired { .. }), "{out:?}");
	let cfg = ctx.store.load().unwrap();
	assert!(cfg.pending.is_none());
	let pin = yenadoer::config::unhex::<32>(&cfg.server.as_ref().unwrap().pin).unwrap();
	let mut ws = yenadoer::ws::connect(&url).unwrap();
	let out = session::run(&mut ws, ctx.clone(), &key, Mode::Connect { pin });
	assert!(matches!(out, Outcome::Protocol(_)), "{out:?}");
	assert_eq!(hex(&server.join().unwrap()), cfg.server.unwrap().pin);
	let log = std::fs::read_to_string(t.path().join("state/audit.log")).unwrap();
	assert!(log.contains("\"event\":\"pair\"") && log.contains("\"op\":\"status\""));
	assert!(!log.contains("hi\""), "no contents in the audit log");
}

struct Local;

impl Dialer for Local {
	fn session(&mut self, url: &str, ctx: Arc<Ctx>, key: &Key, mode: Mode) -> Outcome {
		match yenadoer::ws::connect(url) {
			Ok(mut ws) => session::run(&mut ws, ctx, key, mode),
			Err(e) => Outcome::Io(e.to_string()),
		}
	}
	fn sleep(&mut self, _d: Duration) {}
}

#[test]
fn three_refusals_in_a_row_end_with_exit_code_3() {
	let t = TempDir::new("sess-reject");
	let ctx = ctx(&t);
	let key = ctx.store.key_or_new().unwrap();
	let yena = Yena::new();
	let mut c = ctx.store.load().unwrap();
	c.server = Some(yenadoer::config::Server {
		url: yena.url(),
		pin: hex(&noise::generate_keypair().unwrap().1),
	});
	ctx.store.save(&c).unwrap();
	let server = std::thread::spawn(move || {
		for _ in 0..3 {
			let (tcp, _) = yena.listener.accept().unwrap();
			let mut ws = tungstenite::accept(tcp).unwrap();
			let _hello = bin(&mut ws);
			let _m1 = bin(&mut ws);
			ws.close(Some(tungstenite::protocol::CloseFrame {
				code: 4001.into(),
				reason: "".into(),
			}))
			.unwrap();
			let _ = ws.read();
		}
	});
	assert_eq!(reconnect::run(&mut Local, ctx, &key, Some(10)), EXIT_REJECTED);
	server.join().unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn bash_output_with_a_secret_is_blocked_and_never_sent() {
	let t = TempDir::new("sess-scan");
	let base = ctx(&t);
	let ctx = Arc::new(Ctx {
		store: base.store.clone(),
		prompter: base.prompter.clone(),
		audit: base.audit.clone(),
		sandbox: Sandbox::Seatbelt,
	});
	let key = ctx.store.key_or_new().unwrap();
	let yena = Yena::new();
	let url = yena.url();
	let pin = yena.public;
	let server = std::thread::spawn(move || {
		let (mut ws, mut tr, _) = accept(&yena, None);
		assert_eq!(read(&mut ws, &mut tr)["t"], "hello");
		send(&mut ws, &mut tr, json!({"t": "welcome", "server": "0.1.0"}));
		let cmd = "printf 'key: sk-ant-'; printf 'api03-Zx8Yw7Vu6Ts5Rq4Po3Nm2\\n'; sleep 5";
		send(
			&mut ws,
			&mut tr,
			json!({"t": "call", "id": "s1", "op": "bash", "args": {"folder": "w", "command": cmd}}),
		);
		let mut seen = vec![];
		loop {
			let m = read(&mut ws, &mut tr);
			seen.push(m.to_string());
			if m["t"] == "error" || m["t"] == "result" {
				break (m, seen);
			}
		}
	});
	let mut ws = yenadoer::ws::connect(&url).unwrap();
	let handle = std::thread::spawn(move || session::run(&mut ws, ctx, &key, Mode::Connect { pin }));
	let (last, seen) = server.join().unwrap();
	assert_eq!(last["code"], "blocked", "{seen:?}");
	assert!(last["message"].as_str().unwrap().contains("anthropic-key"));
	assert!(
		seen.iter().all(|m| !m.contains("Zx8Yw7Vu6")),
		"the secret never left the machine: {seen:?}"
	);
	drop(handle);
}
