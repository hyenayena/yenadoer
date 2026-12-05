//! Keeping a doer connected: pairing polls every 10 s until the code expires; a paired doer reconnects with backoff.

use crate::audit::now_secs;
use crate::code::Pairing;
use crate::config::{unhex, Key};
use crate::console::say;
use crate::ops::Ctx;
use crate::session::{self, Mode, Outcome};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_REJECTED: i32 = 3;
const POLL: Duration = Duration::from_secs(10);
const BACKOFF_MAX: u64 = 60;

pub trait Dialer {
	fn session(&mut self, url: &str, ctx: Arc<Ctx>, key: &Key, mode: Mode) -> Outcome;
	fn sleep(&mut self, d: Duration) {
		std::thread::sleep(d);
	}
}

pub struct WsDialer;

impl Dialer for WsDialer {
	fn session(&mut self, url: &str, ctx: Arc<Ctx>, key: &Key, mode: Mode) -> Outcome {
		match crate::ws::connect(url) {
			Ok(mut ws) => session::run(&mut ws, ctx, key, mode),
			Err(e) => Outcome::Io(e.to_string()),
		}
	}
}

fn jitter(secs: u64) -> Duration {
	let mut b = [0u8; 1];
	let _ = getrandom::getrandom(&mut b);
	let f = 0.8 + f64::from(b[0]) / 255.0 * 0.4;
	Duration::from_millis((secs as f64 * 1000.0 * f) as u64)
}

/// Polls in pair mode until yena knows the code or it expires.
pub fn pair<D: Dialer>(d: &mut D, ctx: Arc<Ctx>, key: &Key, p: &Pairing) -> i32 {
	loop {
		if now_secs() >= u64::from(p.expires) {
			say("The pairing code expired; run yenadoer pair again.");
			return EXIT_ERROR;
		}
		match d.session(&p.host, ctx.clone(), key, Mode::Pair(p.clone())) {
			Outcome::Paired { fingerprint } => {
				let on = crate::console::err_colors();
				say(&format!(
					"{} Fingerprint: {}",
					crate::console::paint(&format!("{};{}", crate::console::BOLD, crate::console::GREEN), "Paired.", on),
					crate::console::paint(crate::console::BOLD, &fingerprint, on)
				));
				say("Compare these words with \"doer status\" in Yena. Then allow a folder: yenadoer allow <dir>");
				return EXIT_OK;
			}
			Outcome::Rejected => {
				say("Yena refused the pairing (a different code or key). Run yenadoer pair again.");
				return EXIT_REJECTED;
			}
			_ => d.sleep(POLL),
		}
	}
}

/// Stays connected; three refusals in a row mean yena no longer accepts this doer.
pub fn run<D: Dialer>(d: &mut D, ctx: Arc<Ctx>, key: &Key, max_sessions: Option<usize>) -> i32 {
	let mut backoff = 1u64;
	let mut refused = 0;
	let mut sessions = 0usize;
	// Said once per drop, not on every retry.
	let mut down_said = false;
	loop {
		let cfg = match ctx.store.load() {
			Ok(c) => c,
			Err(e) => {
				say(&e);
				return EXIT_ERROR;
			}
		};
		let Some(server) = cfg.server else {
			say("This doer is not paired. Run: yenadoer pair <url>");
			return EXIT_ERROR;
		};
		let Some(pin) = unhex::<32>(&server.pin) else {
			say("The saved server key is damaged; pair again.");
			return EXIT_ERROR;
		};
		let started = Instant::now();
		let outcome = d.session(&server.url, ctx.clone(), key, Mode::Connect { pin });
		sessions += 1;
		match outcome {
			Outcome::Rejected => {
				refused += 1;
				if refused >= 3 {
					say("Yena did not accept this doer (removed, or Yena's key changed). Pair again: yenadoer pair <url>");
					return EXIT_REJECTED;
				}
			}
			Outcome::Ended | Outcome::Io(_) | Outcome::Protocol(_) | Outcome::UnknownPairing | Outcome::Paired { .. } => refused = 0,
		}
		if matches!(outcome, Outcome::Ended) {
			crate::console::state(false, "disconnected, reconnecting…");
			down_said = true;
		} else if !down_said {
			crate::console::state(false, "Yena unreachable, retrying…");
			down_said = true;
		}
		if max_sessions.is_some_and(|m| sessions >= m) {
			return EXIT_OK;
		}
		if started.elapsed() >= Duration::from_secs(BACKOFF_MAX) {
			backoff = 1;
		}
		d.sleep(jitter(backoff));
		backoff = (backoff * 2).min(BACKOFF_MAX);
	}
}
