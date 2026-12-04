//! Noise handshakes (XXpsk3 for pairing, IK for connecting) and the transport with the rekey rule of protocol v1.

use crate::limits::{MAX_PLAINTEXT, MAX_WS_MESSAGE, REKEY_MESSAGES, REKEY_SECS};
use snow::{Builder, HandshakeState, TransportState};
use std::time::{Duration, Instant};

pub const PAIR: &str = "Noise_XXpsk3_25519_ChaChaPoly_SHA256";
pub const CONNECT: &str = "Noise_IK_25519_ChaChaPoly_SHA256";
pub const PROLOGUE_PREFIX: &[u8] = b"yenadoer/1\n";
pub const HELLO_MAGIC: &[u8; 4] = b"YDO1";
pub const MODE_PAIR: u8 = 1;
pub const MODE_CONNECT: u8 = 2;
pub const REKEY_TEXT: &str = r#"{"t":"rekey"}"#;

pub fn hello(mode: u8, pairing_id: Option<&[u8; 8]>) -> Vec<u8> {
	let mut h = HELLO_MAGIC.to_vec();
	h.push(mode);
	if let Some(id) = pairing_id {
		h.extend_from_slice(id);
	}
	h
}

pub fn prologue(hello: &[u8]) -> Vec<u8> {
	[PROLOGUE_PREFIX, hello].concat()
}

pub fn pair_initiator(key: &[u8; 32], psk: &[u8; 32], prologue: &[u8]) -> Result<HandshakeState, snow::Error> {
	Builder::new(PAIR.parse()?)
		.local_private_key(key)
		.psk(3, psk)
		.prologue(prologue)
		.build_initiator()
}

pub fn connect_initiator(key: &[u8; 32], pin: &[u8; 32], prologue: &[u8]) -> Result<HandshakeState, snow::Error> {
	Builder::new(CONNECT.parse()?)
		.local_private_key(key)
		.remote_public_key(pin)
		.prologue(prologue)
		.build_initiator()
}

pub fn generate_keypair() -> Result<([u8; 32], [u8; 32]), snow::Error> {
	let kp = Builder::new(CONNECT.parse()?).generate_keypair()?;
	let mut private = [0u8; 32];
	let mut public = [0u8; 32];
	private.copy_from_slice(&kp.private);
	public.copy_from_slice(&kp.public);
	Ok((private, public))
}

#[derive(Debug, PartialEq, Eq)]
pub enum TransportError {
	TooLarge,
	Decrypt,
}

/// A side rekeys its send direction every 4096 messages or 10 minutes: it sends `{"t":"rekey"}` last under the old key.
pub struct Transport {
	state: TransportState,
	sent: u64,
	since: Instant,
	every: Duration,
}

impl Transport {
	pub fn new(state: TransportState) -> Self {
		Transport {
			state,
			sent: 0,
			since: Instant::now(),
			every: Duration::from_secs(REKEY_SECS),
		}
	}

	pub fn with_interval(state: TransportState, every: Duration) -> Self {
		Transport {
			state,
			sent: 0,
			since: Instant::now(),
			every,
		}
	}

	pub fn remote_static(&self) -> Option<[u8; 32]> {
		self.state.get_remote_static().and_then(|k| k.try_into().ok())
	}

	pub fn due_rekey(&self) -> bool {
		self.sent + 1 >= REKEY_MESSAGES || self.since.elapsed() >= self.every
	}

	pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, TransportError> {
		if plaintext.len() > MAX_PLAINTEXT {
			return Err(TransportError::TooLarge);
		}
		let mut out = vec![0u8; MAX_WS_MESSAGE];
		let n = self
			.state
			.write_message(plaintext, &mut out)
			.map_err(|_| TransportError::TooLarge)?;
		out.truncate(n);
		self.sent += 1;
		Ok(out)
	}

	/// Sends the rekey message under the current key, then switches the send key.
	pub fn rekey_message(&mut self) -> Result<Vec<u8>, TransportError> {
		let out = self.encrypt(REKEY_TEXT.as_bytes())?;
		self.state.rekey_outgoing();
		self.sent = 0;
		self.since = Instant::now();
		Ok(out)
	}

	/// Decrypts one message; after the peer's rekey message the receive key switches.
	pub fn decrypt(&mut self, message: &[u8]) -> Result<Vec<u8>, TransportError> {
		if message.len() > MAX_WS_MESSAGE {
			return Err(TransportError::TooLarge);
		}
		let mut out = vec![0u8; message.len()];
		let n = self.state.read_message(message, &mut out).map_err(|_| TransportError::Decrypt)?;
		out.truncate(n);
		if out == REKEY_TEXT.as_bytes() {
			self.state.rekey_incoming();
		}
		Ok(out)
	}
}
