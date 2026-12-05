use serde_json::Value;
use snow::Builder;
use std::collections::HashSet;
use std::time::Duration;
use yenadoer::code::{encode, normalize_url, parse, Pairing};
use yenadoer::fingerprint::{fingerprint, words};
use yenadoer::noise::{self, Transport, TransportError, REKEY_TEXT};
use yenadoer::proto::{FromDoer, FromYena};
use yenadoer::scan::{scan_text, StreamScanner};

fn vectors() -> Value {
	serde_json::from_str(include_str!("../protocol/vectors.json")).unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
	(0..s.len())
		.step_by(2)
		.map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
		.collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
	unhex(s).try_into().unwrap()
}

#[test]
fn codes_round_trip_and_bad_ones_are_refused() {
	let v = vectors();
	for c in v["code"]["valid"].as_array().unwrap() {
		let p = parse(c["code"].as_str().unwrap()).unwrap();
		assert_eq!(p.doer_pub, arr::<32>(c["doerPub"].as_str().unwrap()));
		assert_eq!(p.psk, arr::<32>(c["psk"].as_str().unwrap()));
		assert_eq!(p.id, arr::<8>(c["id"].as_str().unwrap()));
		assert_eq!(u64::from(p.expires), c["expires"].as_u64().unwrap());
		assert_eq!(p.host, c["host"].as_str().unwrap());
		let sloppy = c["code"]
			.as_str()
			.unwrap()
			.to_lowercase()
			.replace('-', " ")
			.replacen("yd1 ", "YD1-", 1)
			.replace('0', "o");
		assert_eq!(parse(&sloppy).unwrap(), p, "lowercase, spaces and O for 0 are accepted");
	}
	for c in v["code"]["invalid"].as_array().unwrap() {
		assert!(parse(c["code"].as_str().unwrap()).is_err(), "{}", c["reason"]);
	}
	assert!(
		format!("{:?}", parse(v["code"]["valid"][0]["code"].as_str().unwrap()).unwrap())
			.find("psk")
			.is_none(),
		"Debug hides the PSK"
	);
}

#[test]
fn urls_are_normalized() {
	assert_eq!(normalize_url("ws://Yena.Example.com").unwrap(), "ws://yena.example.com/doer");
	assert_eq!(normalize_url("wss://h:8443/x").unwrap(), "wss://h:8443/x");
	for bad in [
		"http://h",
		"ws://",
		"ws://u@h",
		"ws://h/?q",
		"ws://h/#f",
		"ws://h /x",
		&format!("ws://{}", "a".repeat(200)),
	] {
		assert!(normalize_url(bad).is_err(), "{bad}");
	}
	let p = Pairing {
		doer_pub: [1; 32],
		psk: [2; 32],
		id: [3; 8],
		expires: 9,
		host: "ws://h/doer".into(),
	};
	assert!(encode(&p).starts_with("YD1-"));
}

#[test]
fn fingerprints_use_256_distinct_words() {
	let w = words();
	assert_eq!(w.len(), 256);
	assert_eq!(w.iter().collect::<HashSet<_>>().len(), 256);
	for f in vectors()["fingerprint"].as_array().unwrap() {
		let got = fingerprint(
			&arr::<32>(f["yenaPub"].as_str().unwrap()),
			&arr::<32>(f["doerPub"].as_str().unwrap()),
		);
		assert_eq!(got, f["words"].as_str().unwrap());
		assert_eq!(got.split(' ').count(), 6);
	}
}

fn pair_of(protocol: &str, psk: Option<&[u8; 32]>) -> (Transport, Transport) {
	let (ik, _) = noise::generate_keypair().unwrap();
	let (rk, rpub) = noise::generate_keypair().unwrap();
	let pro = noise::prologue(&noise::hello(noise::MODE_CONNECT, None));
	let mut i = match psk {
		Some(psk) => noise::pair_initiator(&ik, psk, &pro).unwrap(),
		None => noise::connect_initiator(&ik, &rpub, &pro).unwrap(),
	};
	let mut rb = Builder::new(protocol.parse().unwrap()).local_private_key(&rk).prologue(&pro);
	if let Some(psk) = psk {
		rb = rb.psk(3, psk);
	}
	let mut r = rb.build_responder().unwrap();
	let (mut buf, mut out) = ([0u8; 1024], [0u8; 1024]);
	let mut init_turn = true;
	while !(i.is_handshake_finished() && r.is_handshake_finished()) {
		let (w, rd) = if init_turn { (&mut i, &mut r) } else { (&mut r, &mut i) };
		let n = w.write_message(&[], &mut buf).unwrap();
		rd.read_message(&buf[..n], &mut out).unwrap();
		init_turn = !init_turn;
	}
	(
		Transport::new(i.into_transport_mode().unwrap()),
		Transport::with_interval(r.into_transport_mode().unwrap(), Duration::from_secs(600)),
	)
}

#[test]
fn pair_and_connect_handshakes_carry_messages_and_rekey_both_ways() {
	for (proto, psk) in [(noise::PAIR, Some([7u8; 32])), (noise::CONNECT, None)] {
		let (mut a, mut b) = pair_of(proto, psk.as_ref());
		let m = a.encrypt(b"one").unwrap();
		assert_eq!(b.decrypt(&m).unwrap(), b"one");
		let rk = a.rekey_message().unwrap();
		assert_eq!(b.decrypt(&rk).unwrap(), REKEY_TEXT.as_bytes());
		let m = a.encrypt(b"after").unwrap();
		assert_eq!(b.decrypt(&m).unwrap(), b"after");
		let rk = b.rekey_message().unwrap();
		a.decrypt(&rk).unwrap();
		let m = b.encrypt(b"back").unwrap();
		assert_eq!(a.decrypt(&m).unwrap(), b"back");
		let mut bad = a.encrypt(b"flip").unwrap();
		bad[3] ^= 1;
		assert_eq!(b.decrypt(&bad), Err(TransportError::Decrypt));
	}
}

#[test]
fn a_wrong_psk_or_pin_fails_the_handshake() {
	let (ik, _) = noise::generate_keypair().unwrap();
	let (rk, _) = noise::generate_keypair().unwrap();
	let (_, other) = noise::generate_keypair().unwrap();
	let pro = b"p".to_vec();
	let mut i = noise::connect_initiator(&ik, &other, &pro).unwrap();
	let mut r = Builder::new(noise::CONNECT.parse().unwrap())
		.local_private_key(&rk)
		.prologue(&pro)
		.build_responder()
		.unwrap();
	let (mut buf, mut out) = ([0u8; 1024], [0u8; 1024]);
	let n = i.write_message(&[], &mut buf).unwrap();
	assert!(r.read_message(&buf[..n], &mut out).is_err());
}

#[test]
fn messages_refuse_unknown_keys_and_types() {
	let ok: FromYena = serde_json::from_str(r#"{"t":"call","id":"c1","op":"status","args":{}}"#).unwrap();
	assert!(matches!(ok, FromYena::Call { .. }));
	for bad in [
		r#"{"t":"call","id":"c1","op":"status","args":{},"x":1}"#,
		r#"{"t":"nope"}"#,
		r#"{"t":"cancel","id":3}"#,
		r#"{"t":"rekey","x":1}"#,
	] {
		assert!(serde_json::from_str::<FromYena>(bad).is_err(), "{bad}");
	}
	let ev = FromDoer::Event {
		id: "c".into(),
		kind: "ask".into(),
		stream: None,
		data: Some("Read w/a?".into()),
		reason: None,
	};
	assert_eq!(
		serde_json::to_string(&ev).unwrap(),
		r#"{"t":"event","id":"c","kind":"ask","data":"Read w/a?"}"#
	);
	assert!(matches!(
		serde_json::from_str::<FromYena>(r#"{"t":"answer","id":"c","yes":true}"#).unwrap(),
		FromYena::Answer { yes: true, .. }
	));
	assert!(serde_json::from_str::<FromYena>(r#"{"t":"answer","id":"c","yes":"y"}"#).is_err());
	assert_eq!(serde_json::to_string(&FromDoer::Rekey {}).unwrap(), REKEY_TEXT);
}

#[test]
fn scanner_vectors_hit_and_miss_and_a_split_secret_is_found() {
	let v = vectors();
	for h in v["scanner"]["hits"].as_array().unwrap() {
		let parts: Vec<&str> = h["parts"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect();
		let joined = parts.concat();
		assert_eq!(scan_text(&format!("x {joined} y")), h["pattern"].as_str(), "{}", h["pattern"]);
		let mut s = StreamScanner::default();
		assert_eq!(
			s.scan("c1/out", parts[0].as_bytes()),
			None,
			"{}: the first half alone",
			h["pattern"]
		);
		assert_eq!(
			s.scan("c1/out", parts[1].as_bytes()),
			h["pattern"].as_str(),
			"{}: split",
			h["pattern"]
		);
	}
	for m in v["scanner"]["misses"].as_array().unwrap() {
		assert_eq!(scan_text(m.as_str().unwrap()), None, "{m}");
	}
	let mut s = StreamScanner::default();
	s.scan("a", b"sk-ant-api03-Zx8Yw7");
	assert_eq!(s.scan("b", b"Vu6Ts5Rq4Po3Nm2"), None, "carry-over is per key");
}
