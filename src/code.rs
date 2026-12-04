//! Pairing codes: `YD1-` + Crockford base32 of payload || checksum (protocol/README.md, "Pairing code").

use sha2::{Digest, Sha256};

pub const PREFIX: &str = "YD1-";
const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"yenadoer code v1\0";
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const HOST_MAX: usize = 200;
pub const DEFAULT_PATH: &str = "/doer";

#[derive(Clone, PartialEq, Eq)]
pub struct Pairing {
	pub doer_pub: [u8; 32],
	pub psk: [u8; 32],
	pub id: [u8; 8],
	pub expires: u32,
	pub host: String,
}

impl std::fmt::Debug for Pairing {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("Pairing")
			.field("host", &self.host)
			.field("expires", &self.expires)
			.finish_non_exhaustive()
	}
}

fn checksum(payload: &[u8]) -> [u8; 4] {
	let mut h = Sha256::new();
	h.update(DOMAIN);
	h.update(payload);
	let d = h.finalize();
	[d[0], d[1], d[2], d[3]]
}

pub fn base32_encode(bytes: &[u8]) -> String {
	let mut out = String::with_capacity(bytes.len() * 8 / 5 + 1);
	let (mut acc, mut bits) = (0u32, 0u32);
	for &b in bytes {
		acc = (acc << 8) | u32::from(b);
		bits += 8;
		while bits >= 5 {
			bits -= 5;
			out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
		}
	}
	if bits > 0 {
		out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
	}
	out
}

pub fn base32_decode(text: &str) -> Result<Vec<u8>, String> {
	let (mut acc, mut bits) = (0u32, 0u32);
	let mut out = Vec::with_capacity(text.len() * 5 / 8);
	for c in text.chars() {
		let c = match c.to_ascii_uppercase() {
			'O' => '0',
			'I' | 'L' => '1',
			c => c,
		};
		let v = ALPHABET
			.iter()
			.position(|&a| a as char == c)
			.ok_or("a character that is not in the code alphabet")?;
		acc = (acc << 5) | v as u32;
		bits += 5;
		if bits >= 8 {
			bits -= 8;
			out.push((acc >> bits) as u8);
		}
		acc &= (1 << bits) - 1;
	}
	if acc != 0 {
		return Err("stray bits at the end".into());
	}
	Ok(out)
}

/// The URL as both sides store it: `ws`/`wss`, a host, no userinfo, query or fragment, path `/doer` when empty.
pub fn normalize_url(url: &str) -> Result<String, String> {
	let url = url.trim();
	let (scheme, rest) = url.split_once("://").ok_or("the URL needs ws:// or wss://")?;
	let scheme = scheme.to_ascii_lowercase();
	if scheme != "ws" && scheme != "wss" {
		return Err("the URL needs ws:// or wss://".into());
	}
	if rest.contains(['?', '#', '@', '\\']) || rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
		return Err("the URL may not hold a query, fragment, user name, backslash or spaces".into());
	}
	let (authority, path) = match rest.find('/') {
		Some(i) => (&rest[..i], &rest[i..]),
		None => (rest, ""),
	};
	if authority.is_empty() || authority.starts_with(':') {
		return Err("the URL needs a host".into());
	}
	let path = if path.is_empty() || path == "/" { DEFAULT_PATH } else { path };
	let out = format!("{scheme}://{}{path}", authority.to_ascii_lowercase());
	if out.len() > HOST_MAX {
		return Err(format!("the URL is longer than {HOST_MAX} bytes"));
	}
	Ok(out)
}

pub fn encode(p: &Pairing) -> String {
	let mut payload = Vec::with_capacity(78 + p.host.len() + 4);
	payload.push(VERSION);
	payload.extend_from_slice(&p.doer_pub);
	payload.extend_from_slice(&p.psk);
	payload.extend_from_slice(&p.id);
	payload.extend_from_slice(&p.expires.to_be_bytes());
	payload.push(p.host.len() as u8);
	payload.extend_from_slice(p.host.as_bytes());
	let sum = checksum(&payload);
	payload.extend_from_slice(&sum);
	let body = base32_encode(&payload);
	let groups: Vec<&str> = body
		.as_bytes()
		.chunks(8)
		.map(|c| std::str::from_utf8(c).unwrap_or_default())
		.collect();
	format!("{PREFIX}{}", groups.join("-"))
}

pub fn parse(code: &str) -> Result<Pairing, String> {
	let code = code.trim();
	let body = code
		.get(..PREFIX.len())
		.filter(|p| p.eq_ignore_ascii_case(PREFIX))
		.map(|_| &code[PREFIX.len()..])
		.ok_or("not a yenadoer pairing code (YD1-…)")?;
	let compact: String = body.chars().filter(|c| *c != '-' && *c != ' ').collect();
	let bytes = base32_decode(&compact)?;
	if bytes.len() < 83 {
		return Err("the code is too short".into());
	}
	let (payload, sum) = bytes.split_at(bytes.len() - 4);
	if checksum(payload) != sum {
		return Err("the checksum does not match (a typo?)".into());
	}
	if payload[0] != VERSION {
		return Err("an unknown code version".into());
	}
	let host_len = payload[77] as usize;
	if payload.len() != 78 + host_len || host_len == 0 || host_len > HOST_MAX {
		return Err("a malformed code".into());
	}
	let host = std::str::from_utf8(&payload[78..]).map_err(|_| "a malformed host")?.to_string();
	if normalize_url(&host).ok().as_deref() != Some(host.as_str()) {
		return Err("the code names a host that is not a ws:// or wss:// URL".into());
	}
	let mut p = Pairing {
		doer_pub: [0; 32],
		psk: [0; 32],
		id: [0; 8],
		expires: 0,
		host,
	};
	p.doer_pub.copy_from_slice(&payload[1..33]);
	p.psk.copy_from_slice(&payload[33..65]);
	p.id.copy_from_slice(&payload[65..73]);
	p.expires = u32::from_be_bytes([payload[73], payload[74], payload[75], payload[76]]);
	Ok(p)
}
