//! Application messages of protocol v1: one JSON object per Noise transport message.
//! Unknown keys, unknown `t` and wrong types are protocol errors.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
	Invalid,
	UnknownOp,
	NotFound,
	Denied,
	Refused,
	Exists,
	TooLarge,
	Busy,
	Unavailable,
	Blocked,
	Cancelled,
	Failed,
	Protocol,
}

impl ErrorCode {
	pub fn as_str(self) -> &'static str {
		match self {
			ErrorCode::Invalid => "invalid",
			ErrorCode::UnknownOp => "unknown_op",
			ErrorCode::NotFound => "not_found",
			ErrorCode::Denied => "denied",
			ErrorCode::Refused => "refused",
			ErrorCode::Exists => "exists",
			ErrorCode::TooLarge => "too_large",
			ErrorCode::Busy => "busy",
			ErrorCode::Unavailable => "unavailable",
			ErrorCode::Blocked => "blocked",
			ErrorCode::Cancelled => "cancelled",
			ErrorCode::Failed => "failed",
			ErrorCode::Protocol => "protocol",
		}
	}
}

/// yena -> doer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase", deny_unknown_fields)]
pub enum FromYena {
	Welcome { server: String },
	Call { id: String, op: String, args: Value },
	Data { id: String, seq: u64, b64: String, last: bool },
	Cancel { id: String },
	// The user's answer to the call's `ask` event.
	Answer { id: String, yes: bool },
	// A struct variant, so an extra key is refused like everywhere else.
	Rekey {},
}

/// doer -> yena.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase", deny_unknown_fields)]
pub enum FromDoer {
	Hello {
		doer: String,
		proto: u32,
		platform: String,
		arch: String,
	},
	Event {
		id: String,
		kind: String,
		#[serde(skip_serializing_if = "Option::is_none", default)]
		stream: Option<String>,
		#[serde(skip_serializing_if = "Option::is_none", default)]
		data: Option<String>,
		#[serde(skip_serializing_if = "Option::is_none", default)]
		reason: Option<String>,
	},
	Data {
		id: String,
		seq: u64,
		b64: String,
	},
	Result {
		id: String,
		data: Value,
	},
	Error {
		id: String,
		code: ErrorCode,
		message: String,
	},
	Rekey {},
}

pub fn valid_id(id: &str) -> bool {
	!id.is_empty() && id.len() <= 32 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub fn platform() -> &'static str {
	if cfg!(target_os = "macos") {
		"macos"
	} else if cfg!(target_os = "windows") {
		"windows"
	} else {
		"linux"
	}
}

pub fn arch() -> &'static str {
	if cfg!(target_arch = "aarch64") {
		"aarch64"
	} else {
		"x86_64"
	}
}
