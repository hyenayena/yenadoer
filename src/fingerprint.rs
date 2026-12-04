//! Six words both sides show after pairing (protocol/README.md, "Fingerprint").

use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"yenadoer fingerprint v1\0";
const WORDS: &str = include_str!("../protocol/words.txt");

pub fn words() -> Vec<&'static str> {
	WORDS.lines().filter(|l| !l.is_empty()).collect()
}

pub fn fingerprint(yena_pub: &[u8; 32], doer_pub: &[u8; 32]) -> String {
	let mut h = Sha256::new();
	h.update(DOMAIN);
	h.update(yena_pub);
	h.update(doer_pub);
	let d = h.finalize();
	let list = words();
	d[..6].iter().map(|b| list[*b as usize]).collect::<Vec<_>>().join(" ")
}
