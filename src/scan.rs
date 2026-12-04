//! The secret scanner of protocol v1: best effort, on every application message in both directions.
//! A hit names the pattern id, never the text.

use crate::limits::SCAN_CARRY;
use regex::Regex;
use std::collections::HashMap;
use std::sync::OnceLock;

struct Pattern {
	id: &'static str,
	re: Regex,
	entropy: bool,
}

fn patterns() -> &'static [Pattern] {
	static P: OnceLock<Vec<Pattern>> = OnceLock::new();
	P.get_or_init(|| {
		let p = |id, re: &str, entropy| Pattern {
			id,
			re: Regex::new(re).expect("scanner pattern"),
			entropy,
		};
		vec![
			p("pem-private-key", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----", false),
			p("aws-access-key", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", false),
			p(
				"github-token",
				r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})",
				false,
			),
			p("anthropic-key", r"\bsk-ant-[A-Za-z0-9_-]{20,}", false),
			p("openai-key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}", false),
			p("slack-token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}", false),
			p("slack-webhook", r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{20,}", false),
			p("google-api-key", r"\bAIza[0-9A-Za-z_-]{35}", false),
			p("stripe-live-key", r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}", false),
			p("npm-token", r"\bnpm_[A-Za-z0-9]{36}", false),
			p(
				"generic-secret",
				r#"(?i)(?:key|secret|token|passw(?:or)?d|auth)[A-Za-z0-9_.-]*["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{20,})"#,
				true,
			),
		]
	})
}

fn entropy(s: &str) -> f64 {
	let mut counts = [0u32; 256];
	for b in s.bytes() {
		counts[b as usize] += 1;
	}
	let n = s.len() as f64;
	counts
		.iter()
		.filter(|c| **c > 0)
		.map(|c| {
			let p = f64::from(*c) / n;
			-p * p.log2()
		})
		.sum()
}

pub fn scan_text(text: &str) -> Option<&'static str> {
	for p in patterns() {
		if p.entropy {
			for c in p.re.captures_iter(text) {
				if c.get(1).is_some_and(|m| entropy(m.as_str()) >= 3.5) {
					return Some(p.id);
				}
			}
		} else if p.re.is_match(text) {
			return Some(p.id);
		}
	}
	None
}

/// Scans a stream in chunks: the last 512 bytes of each key carry over, so a secret split across chunks is still seen.
#[derive(Default)]
pub struct StreamScanner {
	carry: HashMap<String, Vec<u8>>,
}

impl StreamScanner {
	pub fn scan(&mut self, key: &str, chunk: &[u8]) -> Option<&'static str> {
		let mut buf = self.carry.remove(key).unwrap_or_default();
		buf.extend_from_slice(chunk);
		let hit = scan_text(&String::from_utf8_lossy(&buf));
		let keep = buf.len().saturating_sub(SCAN_CARRY);
		self.carry.insert(key.to_string(), buf.split_off(keep));
		hit
	}

	pub fn forget(&mut self, prefix: &str) {
		self.carry.retain(|k, _| !k.starts_with(prefix));
	}
}
