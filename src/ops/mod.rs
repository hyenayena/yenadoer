//! One call from yena: argument checks, the op, then exactly one result or error.

pub mod bash;
pub mod fs;
pub mod status;

use crate::audit::{fields, Audit};
use crate::config::{Folder, Store};
use crate::confirm::{Answer, Prompter};
use crate::console;
use crate::proto::{ErrorCode, FromDoer};
use crate::sandbox::Sandbox;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::Arc;
use std::time::Instant;

pub type OpResult = Result<Value, (ErrorCode, String)>;

pub struct Ctx {
	pub store: Arc<Store>,
	pub prompter: Arc<dyn Prompter>,
	pub audit: Arc<Audit>,
	pub sandbox: Sandbox,
}

pub struct Chunk {
	pub seq: u64,
	pub bytes: Vec<u8>,
	pub last: bool,
}

#[derive(Clone)]
pub struct Out(pub SyncSender<FromDoer>);

impl Out {
	pub fn send(&self, m: FromDoer) -> bool {
		self.0.send(m).is_ok()
	}
}

pub struct Call {
	pub id: String,
	pub op: String,
	pub args: Value,
	pub cancel: Arc<AtomicBool>,
	pub data: Receiver<Chunk>,
	// Yena's answers to this call's questions.
	pub answers: Receiver<bool>,
	pub out: Out,
}

impl Call {
	pub fn cancelled(&self) -> bool {
		self.cancel.load(Ordering::SeqCst)
	}
}

/// Asks the user in Yena; anything but a yes refuses the call.
pub fn ask(ctx: &Ctx, call: &Call, text: &str) -> Result<(), (ErrorCode, String)> {
	match ctx.prompter.ask(call, text) {
		Answer::Yes => Ok(()),
		Answer::No => err(ErrorCode::Refused, "the user said no"),
		Answer::Timeout => err(ErrorCode::Refused, "no answer from the user in time"),
		Answer::Cancelled => err(ErrorCode::Cancelled, "cancelled"),
	}
}

pub fn err<T>(code: ErrorCode, message: &str) -> Result<T, (ErrorCode, String)> {
	Err((code, message.to_string()))
}

pub fn args<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T, (ErrorCode, String)> {
	serde_json::from_value(v.clone()).map_err(|e| (ErrorCode::Invalid, format!("invalid arguments: {e}")))
}

pub fn folder(ctx: &Ctx, name: &str) -> Result<Folder, (ErrorCode, String)> {
	let c = ctx.store.load().map_err(|e| (ErrorCode::Failed, e))?;
	c.folders.into_iter().find(|f| f.name == name).ok_or((
		ErrorCode::NotFound,
		format!("no allowed folder named \"{}\"", crate::confirm::clean(name, 64)),
	))
}

/// Runs a call to its end and sends its one result or error. Never sends contents to the log or the terminal.
pub fn run(ctx: &Ctx, call: Call) {
	let started = Instant::now();
	let folder = call.args.get("folder").and_then(Value::as_str).unwrap_or("").to_string();
	let target = call
		.args
		.get("path")
		.or_else(|| call.args.get("command"))
		.and_then(Value::as_str)
		.unwrap_or("")
		.to_string();
	let result = match call.op.as_str() {
		"status" => status::status(ctx, &call),
		"read" => fs::read(ctx, &call),
		"write" => fs::write(ctx, &call),
		"bash" => bash::bash(ctx, &call),
		_ => err(ErrorCode::UnknownOp, "unknown op"),
	};
	let result = if call.cancelled() {
		err(ErrorCode::Cancelled, "cancelled")
	} else {
		result
	};
	let ms = started.elapsed().as_millis();
	let outcome = match &result {
		Ok(_) => "ok",
		Err((c, _)) => c.as_str(),
	};
	if let Some(line) = console::call_line(&call.op, &folder, &target, outcome, ms, console::err_colors()) {
		console::say(&line);
	}
	let cmd = if call.op == "bash" {
		Some(json!(crate::confirm::clean(&target, 120)))
	} else {
		None
	};
	let mut f = fields(&[
		("op", json!(call.op)),
		("folder", json!(folder)),
		("outcome", json!(outcome)),
		("ms", json!(ms as u64)),
	]);
	if call.op != "bash" && !target.is_empty() {
		f.insert("path".into(), json!(crate::confirm::clean(&target, 200)));
	}
	if let Some(c) = cmd {
		f.insert("cmd".into(), c);
	}
	ctx.audit.log("call", f);
	let msg = match result {
		Ok(data) => FromDoer::Result { id: call.id.clone(), data },
		Err((code, message)) => FromDoer::Error {
			id: call.id.clone(),
			code,
			message,
		},
	};
	call.out.send(msg);
}
