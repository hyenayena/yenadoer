//! Questions for the person: the doer never asks on its own terminal. It sends Yena an `ask` event with the question,
//! Yena asks the user, and only Yena's `answer` with `yes` lets the call go on; no answer in time is a no.

use crate::limits::PROMPT_SECS;
use crate::ops::Call;
use crate::proto::FromDoer;
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
	Yes,
	No,
	Timeout,
	Cancelled,
}

impl Answer {
	pub fn audit(self) -> &'static str {
		match self {
			Answer::Yes => "yes",
			Answer::Timeout => "timeout",
			Answer::Cancelled => "cancelled",
			Answer::No => "no",
		}
	}
}

pub trait Prompter: Send + Sync {
	fn ask(&self, call: &Call, text: &str) -> Answer;
}

pub fn clean(text: &str, max: usize) -> String {
	let mut out: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
	if out.chars().count() > max {
		out = out.chars().take(max.saturating_sub(1)).collect::<String>() + "…";
	}
	out
}

/// Asks through the call's own connection to Yena.
pub struct YenaPrompter {
	timeout: Duration,
}

impl Default for YenaPrompter {
	fn default() -> Self {
		YenaPrompter {
			timeout: Duration::from_secs(PROMPT_SECS),
		}
	}
}

impl Prompter for YenaPrompter {
	fn ask(&self, call: &Call, text: &str) -> Answer {
		let sent = call.out.send(FromDoer::Event {
			id: call.id.clone(),
			kind: "ask".into(),
			stream: None,
			data: Some(clean(text, 600)),
			reason: None,
		});
		if !sent {
			return Answer::Cancelled;
		}
		let deadline = Instant::now() + self.timeout;
		loop {
			if call.cancelled() {
				return Answer::Cancelled;
			}
			match call.answers.recv_timeout(Duration::from_millis(250)) {
				Ok(true) => return Answer::Yes,
				Ok(false) => return Answer::No,
				Err(RecvTimeoutError::Disconnected) => return Answer::Cancelled,
				Err(RecvTimeoutError::Timeout) if Instant::now() >= deadline => return Answer::Timeout,
				Err(RecvTimeoutError::Timeout) => {}
			}
		}
	}
}

/// A prompter with a fixed answer, for tests.
pub struct Fixed(pub Answer);

impl Prompter for Fixed {
	fn ask(&self, _call: &Call, _text: &str) -> Answer {
		self.0
	}
}
