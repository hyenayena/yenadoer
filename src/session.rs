//! One connection to yena: clear hello, Noise handshake, hello/welcome, then the call loop until the link ends.

use crate::code::Pairing;
use crate::config::{hex, Server, Store};
use crate::fingerprint::fingerprint;
use crate::limits::{ACTIVE_CALLS, HANDSHAKE_SECS, HELLO_SECS, MAX_HANDSHAKE_MESSAGE, OUT_QUEUE};
use crate::noise::{self, Transport};
use crate::ops::{self, Call, Chunk, Ctx, Out};
use crate::proto::{arch, platform, valid_id, ErrorCode, FromDoer, FromYena};
use crate::scan::{scan_text, StreamScanner};
use crate::ws::{Link, Recv};
use base64::Engine;
use serde_json::json;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const CLOSE_FAILED: u16 = 4001;
pub const CLOSE_UNKNOWN_PAIRING: u16 = 4004;
pub const CLOSE_PROTOCOL: u16 = 1002;

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
	Paired { fingerprint: String },
	UnknownPairing,
	Rejected,
	Ended,
	Protocol(String),
	Io(String),
}

pub enum Mode {
	Pair(Pairing),
	Connect { pin: [u8; 32] },
}

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn recv_until<L: Link>(link: &mut L, deadline: Instant) -> Result<Vec<u8>, Outcome> {
	loop {
		if Instant::now() >= deadline {
			return Err(Outcome::Protocol("Yena did not answer in time".into()));
		}
		match link.recv().map_err(|e| Outcome::Io(e.to_string()))? {
			Recv::Msg(m) => return Ok(m),
			Recv::Timeout => {}
			Recv::Closed(Some(CLOSE_UNKNOWN_PAIRING)) => return Err(Outcome::UnknownPairing),
			Recv::Closed(Some(CLOSE_FAILED)) => return Err(Outcome::Rejected),
			Recv::Closed(_) => return Err(Outcome::Ended),
		}
	}
}

fn handshake<L: Link>(link: &mut L, key: &[u8; 32], mode: &Mode) -> Result<Transport, Outcome> {
	let hello = match mode {
		Mode::Pair(p) => noise::hello(noise::MODE_PAIR, Some(&p.id)),
		Mode::Connect { .. } => noise::hello(noise::MODE_CONNECT, None),
	};
	let prologue = noise::prologue(&hello);
	let mut hs = match mode {
		Mode::Pair(p) => noise::pair_initiator(key, &p.psk, &prologue),
		Mode::Connect { pin } => noise::connect_initiator(key, pin, &prologue),
	}
	.map_err(|e| Outcome::Protocol(e.to_string()))?;
	link.send(&hello).map_err(|e| Outcome::Io(e.to_string()))?;
	let deadline = Instant::now() + Duration::from_secs(HANDSHAKE_SECS);
	let mut buf = [0u8; MAX_HANDSHAKE_MESSAGE];
	let mut payload = [0u8; MAX_HANDSHAKE_MESSAGE];
	while !hs.is_handshake_finished() {
		if hs.is_my_turn() {
			let n = hs.write_message(&[], &mut buf).map_err(|e| Outcome::Protocol(e.to_string()))?;
			link.send(&buf[..n]).map_err(|e| Outcome::Io(e.to_string()))?;
		} else {
			let m = recv_until(link, deadline)?;
			if m.len() > MAX_HANDSHAKE_MESSAGE || hs.read_message(&m, &mut payload).is_err() {
				link.close(CLOSE_FAILED);
				return Err(Outcome::Rejected);
			}
		}
	}
	let t = hs.into_transport_mode().map_err(|e| Outcome::Protocol(e.to_string()))?;
	Ok(Transport::new(t))
}

struct Live {
	cancel: Arc<AtomicBool>,
	data: Sender<Chunk>,
	answers: Sender<bool>,
}

pub struct Session<'a, L: Link> {
	link: &'a mut L,
	transport: Transport,
	scanner: StreamScanner,
}

impl<'a, L: Link> Session<'a, L> {
	fn send(&mut self, msg: &FromDoer) -> Result<(), Outcome> {
		let text = serde_json::to_string(msg).map_err(|e| Outcome::Protocol(e.to_string()))?;
		let out = self
			.transport
			.encrypt(text.as_bytes())
			.map_err(|_| Outcome::Protocol("a message over the size limit".into()))?;
		self.link.send(&out).map_err(|e| Outcome::Io(e.to_string()))?;
		if self.transport.due_rekey() {
			let rk = self.transport.rekey_message().map_err(|_| Outcome::Protocol("rekey".into()))?;
			self.link.send(&rk).map_err(|e| Outcome::Io(e.to_string()))?;
		}
		Ok(())
	}

	fn recv(&mut self, deadline: Option<Instant>) -> Result<Option<FromYena>, Outcome> {
		let m = match deadline {
			Some(d) => recv_until(self.link, d)?,
			None => match self.link.recv().map_err(|e| Outcome::Io(e.to_string()))? {
				Recv::Msg(m) => m,
				Recv::Timeout => return Ok(None),
				Recv::Closed(Some(CLOSE_FAILED)) => return Err(Outcome::Rejected),
				Recv::Closed(_) => return Err(Outcome::Ended),
			},
		};
		let plain = self
			.transport
			.decrypt(&m)
			.map_err(|_| Outcome::Protocol("a message did not decrypt".into()))?;
		let text = String::from_utf8(plain).map_err(|_| Outcome::Protocol("not UTF-8".into()))?;
		let msg: FromYena = serde_json::from_str(&text).map_err(|e| Outcome::Protocol(format!("a malformed message: {e}")))?;
		Ok(Some(msg))
	}

	/// The outgoing scan: the JSON text and decoded data, with carry-over per call and stream.
	fn scan_out(&mut self, msg: &FromDoer) -> Option<&'static str> {
		match msg {
			FromDoer::Event {
				id, data: Some(d), stream, ..
			} => self
				.scanner
				.scan(&format!("{id}/out/{}", stream.as_deref().unwrap_or("")), d.as_bytes()),
			FromDoer::Data { id, b64, .. } => B64.decode(b64).ok().and_then(|b| self.scanner.scan(&format!("{id}/data"), &b)),
			other => serde_json::to_string(other).ok().and_then(|t| scan_text(&t)),
		}
	}
}

/// Runs one connection. `ctx` serves the calls; the config's pin and pending pairing are updated in pair mode.
pub fn run<L: Link>(link: &mut L, ctx: Arc<Ctx>, key: &crate::config::Key, mode: Mode) -> Outcome {
	let transport = match handshake(link, &key.private, &mode) {
		Ok(t) => t,
		Err(o) => return o,
	};
	let mut s = Session {
		link,
		transport,
		scanner: StreamScanner::default(),
	};
	let hello = FromDoer::Hello {
		doer: crate::VERSION.into(),
		proto: crate::PROTO,
		platform: platform().into(),
		arch: arch().into(),
	};
	if let Err(o) = s.send(&hello) {
		return o;
	}
	match s.recv(Some(Instant::now() + Duration::from_secs(HELLO_SECS))) {
		Ok(Some(FromYena::Welcome { .. })) => {}
		Ok(_) => return close(s.link, Outcome::Protocol("Yena did not welcome the doer".into())),
		Err(o) => return o,
	}
	if let Mode::Pair(p) = &mode {
		let Some(yena) = s.transport.remote_static() else {
			return Outcome::Protocol("no server key".into());
		};
		let store: &Store = &ctx.store;
		let saved = store.load().and_then(|mut c| {
			c.server = Some(Server {
				url: p.host.clone(),
				pin: hex(&yena),
			});
			c.pending = None;
			store.save(&c)
		});
		if let Err(e) = saved {
			return Outcome::Io(e);
		}
		ctx.audit.log("pair", crate::audit::fields(&[("outcome", json!("ok"))]));
		s.link.close(1000);
		return Outcome::Paired {
			fingerprint: fingerprint(&yena, &key.public),
		};
	}
	ctx.audit.log("connect", crate::audit::fields(&[("outcome", json!("ok"))]));
	crate::console::state(true, "connected to Yena");
	serve(&mut s, ctx)
}

fn close<L: Link>(link: &mut L, o: Outcome) -> Outcome {
	if matches!(o, Outcome::Protocol(_)) {
		link.close(CLOSE_PROTOCOL);
	}
	o
}

fn serve<L: Link>(s: &mut Session<'_, L>, ctx: Arc<Ctx>) -> Outcome {
	let (out_tx, out_rx): (_, Receiver<FromDoer>) = sync_channel(OUT_QUEUE);
	let mut calls: HashMap<String, Live> = HashMap::new();
	let outcome = 'outer: loop {
		while let Ok(msg) = out_rx.try_recv() {
			let id = match &msg {
				FromDoer::Event { id, .. } | FromDoer::Data { id, .. } | FromDoer::Result { id, .. } | FromDoer::Error { id, .. } => {
					id.clone()
				}
				_ => String::new(),
			};
			if !calls.contains_key(&id) {
				continue;
			}
			let finished = matches!(msg, FromDoer::Result { .. } | FromDoer::Error { .. });
			let msg = match s.scan_out(&msg) {
				Some(pattern) => {
					if let Some(c) = calls.get(&id) {
						c.cancel.store(true, Ordering::SeqCst);
					}
					ctx.audit.log(
						"blocked",
						crate::audit::fields(&[("pattern", json!(pattern)), ("dir", json!("out"))]),
					);
					calls.remove(&id);
					FromDoer::Error {
						id: id.clone(),
						code: ErrorCode::Blocked,
						message: format!("the secret scanner stopped it ({pattern})"),
					}
				}
				None => msg,
			};
			if finished {
				calls.remove(&id);
				s.scanner.forget(&format!("{id}/"));
			}
			if let Err(o) = s.send(&msg) {
				break 'outer o;
			}
		}
		let msg = match s.recv(None) {
			Ok(None) => continue,
			Ok(Some(m)) => m,
			Err(o) => break close(s.link, o),
		};
		if let Some(pattern) = scan_in(&mut s.scanner, &msg) {
			ctx.audit.log(
				"blocked",
				crate::audit::fields(&[("pattern", json!(pattern)), ("dir", json!("in"))]),
			);
			if let Some(id) = msg_id(&msg) {
				if let Some(c) = calls.remove(&id) {
					c.cancel.store(true, Ordering::SeqCst);
				}
				let _ = s.send(&FromDoer::Error {
					id,
					code: ErrorCode::Blocked,
					message: format!("the secret scanner stopped it ({pattern})"),
				});
			}
			continue;
		}
		match msg {
			FromYena::Call { id, op, args } => {
				if !valid_id(&id) || calls.contains_key(&id) {
					break close(s.link, Outcome::Protocol("a bad or repeated call id".into()));
				}
				if calls.len() >= ACTIVE_CALLS {
					let _ = s.send(&FromDoer::Error {
						id,
						code: ErrorCode::Busy,
						message: "too many calls at once".into(),
					});
					continue;
				}
				let cancel = Arc::new(AtomicBool::new(false));
				let (dtx, drx) = channel();
				let (atx, arx) = channel();
				calls.insert(
					id.clone(),
					Live {
						cancel: cancel.clone(),
						data: dtx,
						answers: atx,
					},
				);
				let call = Call {
					id,
					op,
					args,
					cancel,
					data: drx,
					answers: arx,
					out: Out(out_tx.clone()),
				};
				let ctx = ctx.clone();
				std::thread::spawn(move || ops::run(&ctx, call));
			}
			FromYena::Data { id, seq, b64, last } => {
				let Some(c) = calls.get(&id) else {
					break close(s.link, Outcome::Protocol("data for an unknown call".into()));
				};
				let Ok(bytes) = B64.decode(&b64) else {
					break close(s.link, Outcome::Protocol("data that is not base64".into()));
				};
				let _ = c.data.send(Chunk { seq, bytes, last });
			}
			FromYena::Cancel { id } => {
				let Some(c) = calls.get(&id) else {
					break close(s.link, Outcome::Protocol("cancel for an unknown call".into()));
				};
				c.cancel.store(true, Ordering::SeqCst);
			}
			// An answer may come after the call ended (cancelled or timed out): then it is dropped.
			FromYena::Answer { id, yes } => {
				if let Some(c) = calls.get(&id) {
					let _ = c.answers.send(yes);
				}
			}
			FromYena::Rekey {} => {}
			FromYena::Welcome { .. } => break close(s.link, Outcome::Protocol("a second welcome".into())),
		}
	};
	for c in calls.values() {
		c.cancel.store(true, Ordering::SeqCst);
	}
	ctx.audit.log(
		"disconnect",
		crate::audit::fields(&[("outcome", json!(format!("{outcome:?}").chars().take(60).collect::<String>()))]),
	);
	outcome
}

fn msg_id(m: &FromYena) -> Option<String> {
	match m {
		FromYena::Call { id, .. } | FromYena::Data { id, .. } | FromYena::Cancel { id } | FromYena::Answer { id, .. } => Some(id.clone()),
		_ => None,
	}
}

fn scan_in(scanner: &mut StreamScanner, m: &FromYena) -> Option<&'static str> {
	match m {
		FromYena::Data { id, b64, .. } => B64.decode(b64).ok().and_then(|b| scanner.scan(&format!("{id}/in"), &b)),
		other => serde_json::to_string(other).ok().and_then(|t| scan_text(&t)),
	}
}
