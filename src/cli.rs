//! The yenadoer command line (hand-parsed): pair, run, allow, disallow, folders, status, unpair, audit.

use crate::audit::{now_secs, Audit};
use crate::code::{encode, normalize_url, Pairing};
use crate::config::{allow, hex, unhex, AllowContext, Pending, Store, SYSTEM_DIRS};
use crate::confirm::YenaPrompter;
use crate::console::{self, paint, BOLD, CYAN, DIM, RED, YELLOW};
use crate::fingerprint::fingerprint;
use crate::limits::{CODE_TTL_MAX_SECS, CODE_TTL_SECS};
use crate::ops::Ctx;
use crate::platform;
use crate::reconnect::{self, WsDialer, EXIT_ERROR, EXIT_OK};
use crate::sandbox::Sandbox;
use std::path::PathBuf;
use std::sync::Arc;

pub const EXIT_USAGE: i32 = 2;

const USAGE: &str = "Usage: yenadoer [command]   (no command: run)
  pair <ws://host|wss://host> [--ttl <time>] [--new]
                                pair with a Yena server (prints a code to paste into Yena);
                                the same code again until it expires (--new: a fresh one);
                                --ttl: how long a new code lives, 1m to 7d (default 10m)
  run                           stay connected to the paired Yena (the default)
  allow <dir> [--name <n>] [--net] [--confirm]
                                let Yena work in a folder (--net: bash may use the network;
                                --confirm: ask here before every bash command)
  disallow <name>               take a folder back
  folders                       list the allowed folders
  status                        the pairing, the folders and the bash sandbox
  unpair                        forget the server and make a new doer key
  audit [--tail <n>]            the last entries of the audit log (default 20)
  --version, help";

fn stores() -> Result<(Store, Option<PathBuf>), String> {
	let dir = platform::moved(platform::config_dir()).ok_or("no home folder to keep the config in")?;
	Ok((Store::new(dir), platform::moved(platform::state_dir())))
}

pub fn sandbox() -> Sandbox {
	crate::sandbox::detect()
}

fn ctx(store: Store, state: Option<PathBuf>) -> Arc<Ctx> {
	Arc::new(Ctx {
		store: Arc::new(store),
		prompter: Arc::new(YenaPrompter::default()),
		audit: Arc::new(Audit::new(state)),
		sandbox: sandbox(),
	})
}

pub fn main(args: Vec<String>) -> i32 {
	if platform::is_root() {
		eprintln!("yenadoer does not run as root");
		return EXIT_ERROR;
	}
	let words: Vec<&str> = args.iter().map(String::as_str).collect();
	let result = match words.as_slice() {
		["--version"] | ["-V"] => {
			println!("yenadoer {}", crate::VERSION);
			Ok(EXIT_OK)
		}
		["help"] | ["--help"] | ["-h"] => {
			println!("{USAGE}");
			Ok(EXIT_OK)
		}
		["pair", url, rest @ ..] => pair_cmd(url, rest),
		[] | ["run"] => run(),
		["allow", dir, rest @ ..] => allow_cmd(dir, rest),
		["disallow", name] => disallow(name),
		["folders"] => folders(),
		["status"] => status(),
		["unpair"] => unpair(),
		["audit"] => audit(20),
		["audit", "--tail", n] => n.parse().map_err(|_| "--tail needs a number".to_string()).and_then(audit),
		_ => {
			eprintln!("{USAGE}");
			return EXIT_USAGE;
		}
	};
	result.unwrap_or_else(|e| {
		eprintln!("{} {e}", paint(&format!("{BOLD};{RED}"), "yenadoer:", console::err_colors()));
		EXIT_ERROR
	})
}

/// `10m`, `2h`, `7d`, `90s`: seconds, between a minute and CODE_TTL_MAX_SECS.
pub fn parse_ttl(s: &str) -> Result<u32, String> {
	let bad = || format!("--ttl takes a time like 30m, 12h or 7d (1m to 7d), not {s:?}");
	let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?);
	let n: u32 = num.parse().map_err(|_| bad())?;
	let secs = match unit {
		"s" => Some(n),
		"m" => n.checked_mul(60),
		"h" => n.checked_mul(3600),
		"d" => n.checked_mul(86_400),
		_ => None,
	}
	.ok_or_else(bad)?;
	if !(60..=CODE_TTL_MAX_SECS).contains(&secs) {
		return Err(bad());
	}
	Ok(secs)
}

/// A pending code is shown again while it is still valid for the same server.
pub fn reusable(pending: &Pending, url: &str, now: u64) -> bool {
	pending.url == url && now < u64::from(pending.expires)
}

/// How long until `expires`, for people: `9m`, `23h 59m`, `6d 23h`.
pub fn left(expires: u32, now: u64) -> String {
	let s = u64::from(expires).saturating_sub(now);
	match s {
		0..=59 => format!("{s}s"),
		60..=3599 => format!("{}m", s / 60),
		3600..=86_399 => format!("{}h {}m", s / 3600, s % 3600 / 60),
		_ => format!("{}d {}h", s / 86_400, s % 86_400 / 3600),
	}
}

fn pair_cmd(url: &str, rest: &[&str]) -> Result<i32, String> {
	let (mut ttl, mut fresh) = (None, false);
	let mut it = rest.iter();
	while let Some(w) = it.next() {
		match *w {
			"--ttl" => ttl = Some(parse_ttl(it.next().ok_or("--ttl needs a time, like 12h")?)?),
			"--new" => fresh = true,
			_ => {
				eprintln!("{USAGE}");
				return Ok(EXIT_USAGE);
			}
		}
	}
	pair(url, ttl, fresh)
}

fn pair(url: &str, ttl: Option<u32>, fresh: bool) -> Result<i32, String> {
	let url = normalize_url(url)?;
	let (store, state) = stores()?;
	let _lock = platform::single(&store.dir)?;
	console::title();
	let key = store.key_or_new()?;
	let mut c = store.load()?;
	let now = now_secs();
	let kept = c
		.pending
		.as_ref()
		.filter(|p| !fresh && ttl.is_none() && reusable(p, &url, now))
		.and_then(|p| Some((unhex::<32>(&p.psk)?, unhex::<8>(&p.id)?, p.expires)));
	let (psk, id, expires) = match kept {
		Some(k) => k,
		None => {
			let mut psk = [0u8; 32];
			let mut id = [0u8; 8];
			getrandom::getrandom(&mut psk).map_err(|e| e.to_string())?;
			getrandom::getrandom(&mut id).map_err(|e| e.to_string())?;
			let expires = (now as u32).saturating_add(ttl.unwrap_or(CODE_TTL_SECS));
			c.pending = Some(Pending {
				id: hex(&id),
				psk: hex(&psk),
				expires,
				url: url.clone(),
			});
			store.save(&c)?;
			(psk, id, expires)
		}
	};
	let p = Pairing {
		doer_pub: key.public,
		psk,
		id,
		expires,
		host: url.clone(),
	};
	let again = if kept.is_some() { "the same code as before, " } else { "" };
	let on = console::out_colors();
	println!(
		"Pairing code {}\n\n  {}\n",
		paint(DIM, &format!("({again}valid for {}, single use)", left(expires, now)), on),
		paint(&format!("{BOLD};{CYAN}"), &encode(&p), on)
	);
	println!("In Yena (only you can do this, not an assistant):\n  account add <name> --kind doer\n  account secret <name> code   (paste the code)\n  account grant doer            (once)\n\nWaiting for Yena at {url}…");
	let ctx = ctx(store, state);
	let code = reconnect::pair(&mut WsDialer, ctx.clone(), &key, &p);
	if code != EXIT_OK {
		return Ok(code);
	}
	Ok(reconnect::run(&mut WsDialer, ctx, &key, None))
}

fn run() -> Result<i32, String> {
	let (store, state) = stores()?;
	let _lock = platform::single(&store.dir)?;
	console::title();
	let key = store.key()?.ok_or("this doer has no key yet; pair first: yenadoer pair <url>")?;
	let c = store.load()?;
	let ctx = ctx(store, state);
	let bash = match &ctx.sandbox {
		Sandbox::Unavailable(why) => format!("unavailable: {why}"),
		s => s.name().to_string(),
	};
	let url = c.server.as_ref().map(|s| s.url.clone()).unwrap_or_default();
	let on = console::err_colors();
	let folders = c.folders.iter().map(|f| f.name.as_str()).collect::<Vec<_>>().join(", ");
	eprintln!(
		"{} {} {} {url}\n{} {bash} {} {}\n",
		paint(&format!("{BOLD};{}", console::GOLD), "YENADOER", on),
		paint(DIM, crate::VERSION, on),
		paint(DIM, "→", on),
		paint(DIM, "bash", on),
		paint(DIM, "folders", on),
		if folders.is_empty() {
			paint(YELLOW, "none: yenadoer allow <dir>", on)
		} else {
			paint(BOLD, &folders, on)
		}
	);
	Ok(reconnect::run(&mut WsDialer, ctx, &key, None))
}

fn allow_cmd(dir: &str, rest: &[&str]) -> Result<i32, String> {
	let (mut name, mut net, mut confirm) = (None, false, false);
	let mut it = rest.iter();
	while let Some(w) = it.next() {
		match *w {
			"--net" => net = true,
			"--confirm" => confirm = true,
			"--name" => name = Some(it.next().ok_or("--name needs a value")?.to_string()),
			other => return Err(format!("unknown option {other}")),
		}
	}
	let (store, state) = stores()?;
	let mut c = store.load()?;
	let home = platform::home();
	let protected: Vec<PathBuf> = [Some(store.dir.clone()), state].into_iter().flatten().collect();
	let ctx = AllowContext {
		home: home.as_deref(),
		protected: &protected,
		system: SYSTEM_DIRS,
	};
	let f = allow(&mut c, std::path::Path::new(dir), name.as_deref(), net, confirm, &ctx)?;
	store.save(&c)?;
	println!(
		"Allowed \"{}\": {}{}{}",
		f.name,
		f.path,
		if f.net { " (network on)" } else { "" },
		if f.confirm { " (confirm each command)" } else { "" }
	);
	Ok(EXIT_OK)
}

fn disallow(name: &str) -> Result<i32, String> {
	let (store, _) = stores()?;
	let mut c = store.load()?;
	let before = c.folders.len();
	c.folders.retain(|f| f.name != name);
	if c.folders.len() == before {
		return Err(format!("no allowed folder named \"{name}\""));
	}
	store.save(&c)?;
	println!("\"{name}\" is no longer allowed");
	Ok(EXIT_OK)
}

fn folders() -> Result<i32, String> {
	let (store, _) = stores()?;
	let c = store.load()?;
	if c.folders.is_empty() {
		println!("No allowed folders. Add one: yenadoer allow <dir>");
	}
	for f in &c.folders {
		println!(
			"{} {}{}{}",
			f.name,
			f.path,
			if f.net { " net" } else { "" },
			if f.confirm { " confirm" } else { "" }
		);
	}
	Ok(EXIT_OK)
}

fn status() -> Result<i32, String> {
	let (store, _) = stores()?;
	let c = store.load()?;
	let key = store.key()?;
	match (&c.server, &key) {
		(Some(s), Some(k)) => {
			let words = unhex::<32>(&s.pin)
				.map(|pin| fingerprint(&pin, &k.public))
				.unwrap_or_else(|| "(damaged pin)".into());
			println!("Paired with {}\nFingerprint: {words}", s.url);
		}
		_ if c.pending.is_some() => match &c.pending {
			Some(p) if now_secs() < u64::from(p.expires) => println!(
				"Pairing pending: the code is valid for {} more (yenadoer pair shows it again)",
				left(p.expires, now_secs())
			),
			_ => println!("Pairing pending, but the code expired: run yenadoer pair again"),
		},
		_ => println!("Not paired"),
	}
	match sandbox() {
		Sandbox::Unavailable(why) => println!("bash: unavailable ({why})"),
		s => println!("bash: {}", s.name()),
	}
	println!(
		"Folders: {}",
		if c.folders.is_empty() {
			"none".to_string()
		} else {
			c.folders.iter().map(|f| f.name.clone()).collect::<Vec<_>>().join(", ")
		}
	);
	Ok(EXIT_OK)
}

fn unpair() -> Result<i32, String> {
	let (store, _) = stores()?;
	let mut c = store.load()?;
	c.server = None;
	c.pending = None;
	store.save(&c)?;
	store.new_key()?;
	println!("Unpaired: the server is forgotten and this doer has a new key. In Yena: account remove <name>");
	Ok(EXIT_OK)
}

fn audit(tail: usize) -> Result<i32, String> {
	let (_, state) = stores()?;
	let file = state.ok_or("no state folder")?.join("audit.log");
	let text = std::fs::read_to_string(&file).unwrap_or_default();
	let lines: Vec<&str> = text.lines().collect();
	for l in &lines[lines.len().saturating_sub(tail)..] {
		println!("{l}");
	}
	Ok(EXIT_OK)
}
