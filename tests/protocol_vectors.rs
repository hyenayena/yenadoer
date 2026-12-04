//! Generates protocol/vectors.json from fixed keys and checks that the file matches (drift fails).
//! Regenerate: cargo test --locked --test protocol_vectors -- --ignored generate

use serde_json::{json, Value};
use snow::Builder;
use yenadoer::code::{encode, Pairing};
use yenadoer::fingerprint::fingerprint;
use yenadoer::noise::{hello, prologue, CONNECT, MODE_CONNECT, MODE_PAIR, PAIR, REKEY_TEXT};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/protocol/vectors.json");

fn hex(b: &[u8]) -> String {
	b.iter().map(|x| format!("{x:02x}")).collect()
}

fn key(seed: u8) -> [u8; 32] {
	let mut k = [0u8; 32];
	for (i, b) in k.iter_mut().enumerate() {
		*b = seed.wrapping_mul(31).wrapping_add(i as u8 * 7);
	}
	k
}

fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
	use snow::params::DHChoice;
	use snow::resolvers::{CryptoResolver, DefaultResolver};
	let mut dh = DefaultResolver.resolve_dh(&DHChoice::Curve25519).unwrap();
	dh.set(private);
	let mut out = [0u8; 32];
	out.copy_from_slice(dh.pubkey());
	out
}

fn transcript(name: &str, protocol: &str, mode: u8) -> Value {
	let (is, ie, rs, re) = (key(1), key(2), key(3), key(4));
	let psk = key(5);
	let id = [0xa1u8, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18];
	let hello = hello(mode, if mode == MODE_PAIR { Some(&id) } else { None });
	let pro = prologue(&hello);
	let rpub = x25519_public(&rs);
	let mut ib = Builder::new(protocol.parse().unwrap())
		.local_private_key(&is)
		.prologue(&pro)
		.fixed_ephemeral_key_for_testing_only(&ie);
	let mut rb = Builder::new(protocol.parse().unwrap())
		.local_private_key(&rs)
		.prologue(&pro)
		.fixed_ephemeral_key_for_testing_only(&re);
	if mode == MODE_PAIR {
		ib = ib.psk(3, &psk);
		rb = rb.psk(3, &psk);
	} else {
		ib = ib.remote_public_key(&rpub);
	}
	let mut init = ib.build_initiator().unwrap();
	let mut resp = rb.build_responder().unwrap();
	let mut messages = vec![];
	let mut buf = [0u8; 1024];
	let mut out = [0u8; 1024];
	let mut turn_init = true;
	while !(init.is_handshake_finished() && resp.is_handshake_finished()) {
		let (w, r) = if turn_init {
			(&mut init, &mut resp)
		} else {
			(&mut resp, &mut init)
		};
		let n = w.write_message(&[], &mut buf).unwrap();
		r.read_message(&buf[..n], &mut out).unwrap();
		messages.push(hex(&buf[..n]));
		turn_init = !turn_init;
	}
	let hash = hex(init.get_handshake_hash());
	assert_eq!(hash, hex(resp.get_handshake_hash()));
	let mut i = init.into_transport_mode().unwrap();
	let mut r = resp.into_transport_mode().unwrap();
	let plain = [
		(
			"i2r",
			r#"{"t":"hello","doer":"0.1.0","proto":1,"platform":"macos","arch":"aarch64"}"#,
		),
		("r2i", r#"{"t":"welcome","server":"0.1.0"}"#),
		("r2i", r#"{"t":"call","id":"c1","op":"status","args":{}}"#),
		("i2r", r#"{"t":"result","id":"c1","data":{"bash":"seatbelt"}}"#),
		("i2r", REKEY_TEXT),
		(
			"i2r",
			r#"{"t":"event","id":"c2","kind":"output","stream":"stdout","data":"after the doer rekeyed\n"}"#,
		),
		("r2i", REKEY_TEXT),
		("r2i", r#"{"t":"cancel","id":"c2"}"#),
		("i2r", r#"{"t":"error","id":"c2","code":"cancelled","message":"cancelled"}"#),
	];
	let mut transport = vec![];
	for (dir, text) in plain {
		let (w, rd) = if dir == "i2r" { (&mut i, &mut r) } else { (&mut r, &mut i) };
		let n = w.write_message(text.as_bytes(), &mut buf).unwrap();
		let m = rd.read_message(&buf[..n], &mut out).unwrap();
		assert_eq!(&out[..m], text.as_bytes());
		transport.push(json!({"dir": dir, "plaintext": text, "ciphertext": hex(&buf[..n])}));
		if text == REKEY_TEXT {
			w.rekey_outgoing();
			rd.rekey_incoming();
		}
	}
	let mut t = json!({
		"name": name, "protocol": protocol, "prologue": hex(&pro),
		"initStatic": hex(&is), "initEphemeral": hex(&ie), "respStatic": hex(&rs), "respEphemeral": hex(&re),
		"handshake": messages, "handshakeHash": hash, "transport": transport,
	});
	if mode == MODE_PAIR {
		t["psk"] = json!(hex(&psk));
	}
	t
}

fn split(s: &str) -> Value {
	let mid = s.len() / 2;
	json!([&s[..mid], &s[mid..]])
}

fn generate() -> Value {
	let pairing = Pairing {
		doer_pub: x25519_public(&key(1)),
		psk: key(5),
		id: [1, 2, 3, 4, 5, 6, 7, 8],
		expires: 1_800_000_000,
		host: "ws://yena.example.com/doer".into(),
	};
	let long = Pairing {
		host: format!("wss://{}.example.com/doer", "a".repeat(170)),
		..pairing.clone()
	};
	let valid: Vec<Value> = [&pairing, &long]
		.iter()
		.map(
			|p| json!({"doerPub": hex(&p.doer_pub), "psk": hex(&p.psk), "id": hex(&p.id), "expires": p.expires, "host": p.host, "code": encode(p)}),
		)
		.collect();
	let good = encode(&pairing);
	let flipped = {
		let mut c: Vec<char> = good.chars().collect();
		let at = c.len() - 3;
		c[at] = if c[at] == 'A' { 'B' } else { 'A' };
		c.into_iter().collect::<String>()
	};
	let wrong_version = {
		let mut payload = vec![2u8];
		payload.extend_from_slice(&[0u8; 76]);
		payload.push(1);
		payload.push(b'x');
		format!("YD1-{}", yenadoer::code::base32_encode(&payload))
	};
	let http = encode(&Pairing {
		host: "http://yena.example.com/doer".into(),
		..pairing.clone()
	});
	let invalid = json!([
		{"code": flipped, "reason": "checksum"},
		{"code": good.replacen("YD1-", "YA1-", 1), "reason": "prefix"},
		{"code": format!("{good}U"), "reason": "alphabet"},
		{"code": wrong_version, "reason": "checksum"},
		{"code": http, "reason": "host"},
		{"code": "YD1-0000", "reason": "short"},
	]);
	let (y, d) = (x25519_public(&key(3)), x25519_public(&key(1)));
	let fps = json!([
		{"yenaPub": hex(&y), "doerPub": hex(&d), "words": fingerprint(&y, &d)},
		{"yenaPub": hex(&d), "doerPub": hex(&y), "words": fingerprint(&d, &y)},
	]);
	let id = [0xa1u8, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18];
	let hellos = json!([
		{"mode": "pair", "id": hex(&id), "bytes": hex(&hello(MODE_PAIR, Some(&id))), "prologue": hex(&prologue(&hello(MODE_PAIR, Some(&id))))},
		{"mode": "connect", "bytes": hex(&hello(MODE_CONNECT, None)), "prologue": hex(&prologue(&hello(MODE_CONNECT, None)))},
	]);
	let hits = json!([
		{"parts": ["-----BEGIN OPENSSH PRIV", "ATE KEY-----"], "pattern": "pem-private-key"},
		{"parts": ["-----BEGIN RSA PRIV", "ATE KEY-----"], "pattern": "pem-private-key"},
		{"parts": split(&format!("AKIA{}", "Q7ZK3M2PX9RW4T6V")), "pattern": "aws-access-key"},
		{"parts": split(&format!("ghp_{}", "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5")), "pattern": "github-token"},
		{"parts": split(&format!("github_pat_{}", "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRS")), "pattern": "github-token"},
		{"parts": split(&format!("sk-ant-{}", "api03-Zx8Yw7Vu6Ts5Rq4Po3Nm2")), "pattern": "anthropic-key"},
		{"parts": split(&format!("sk-proj-{}", "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2")), "pattern": "openai-key"},
		{"parts": ["xoxb-12", "3456789012-abcdefABCDEF"], "pattern": "slack-token"},
		{"parts": split(&format!("https://hooks.slack.com/services/{}", "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX")), "pattern": "slack-webhook"},
		{"parts": split(&format!("AIza{}", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q")), "pattern": "google-api-key"},
		{"parts": split(&format!("sk_live_{}", "4eC39HqLyjWDarjtT1zdp7dc")), "pattern": "stripe-live-key"},
		{"parts": split(&format!("npm_{}", "aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2")), "pattern": "npm-token"},
		{"parts": split(&format!("API_TOKEN={}", "q8Zr2Lm5Xv9Tb3Nc7Wd1Hf6Jk4Pg0Ys")), "pattern": "generic-secret"},
		{"parts": split(&format!("\"password\": \"{}\"", "Tr0ub4dorX3xKq9mZ2vL7pW5nB8cX1")), "pattern": "generic-secret"},
	]);
	let misses = json!([
		"public key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
		"token=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"sk-short",
		"the key is in the vault",
		"commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
	]);
	json!({
		"v": 1,
		"code": {"valid": valid, "invalid": invalid},
		"fingerprint": fps,
		"hello": hellos,
		"transcripts": [transcript("pair", PAIR, MODE_PAIR), transcript("connect", CONNECT, MODE_CONNECT)],
		"scanner": {"hits": hits, "misses": misses},
	})
}

#[test]
fn vectors_match_the_file() {
	let file: Value = serde_json::from_str(&std::fs::read_to_string(FILE).expect("protocol/vectors.json; generate it")).unwrap();
	assert_eq!(
		file,
		generate(),
		"protocol/vectors.json drifted from the code; regenerate it and check the TypeScript side"
	);
}

#[test]
#[ignore]
fn generate_file() {
	let text = serde_json::to_string_pretty(&generate()).unwrap() + "\n";
	std::fs::write(FILE, text).unwrap();
}
