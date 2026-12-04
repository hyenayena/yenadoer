use super::{Call, Ctx, OpResult};
use crate::limits::{OUTPUT_MAX, READ_MAX, TIMEOUT_MAX, WRITE_MAX};
use crate::proto::{arch, platform, ErrorCode};
use crate::sandbox::Sandbox;
use serde_json::json;

pub fn status(ctx: &Ctx, call: &Call) -> OpResult {
	if !call.args.as_object().is_some_and(|o| o.is_empty()) {
		return Err((ErrorCode::Invalid, "status takes no arguments".into()));
	}
	let c = ctx.store.load().map_err(|e| (ErrorCode::Failed, e))?;
	let mut out = json!({
		"doer": crate::VERSION, "proto": crate::PROTO, "platform": platform(), "arch": arch(),
		"bash": ctx.sandbox.name(),
		"folders": c.folders.iter().map(|f| json!({"name": f.name, "net": f.net, "confirm": f.confirm})).collect::<Vec<_>>(),
		"limits": {"readMax": READ_MAX, "writeMax": WRITE_MAX, "outputMax": OUTPUT_MAX, "timeoutMax": TIMEOUT_MAX},
	});
	if let Sandbox::Unavailable(why) = &ctx.sandbox {
		out["bashReason"] = json!(why);
	}
	Ok(out)
}
