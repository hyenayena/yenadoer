//! The WebSocket link to yena: binary messages only, no Origin, no compression, frames up to 65 535 bytes.

use crate::limits::MAX_WS_MESSAGE;
use std::io::{self, ErrorKind};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;
use tungstenite::protocol::{frame::coding::CloseCode, CloseFrame, WebSocketConfig};
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Message, WebSocket};

pub enum Recv {
	Msg(Vec<u8>),
	Timeout,
	Closed(Option<u16>),
}

pub trait Link {
	fn send(&mut self, bytes: &[u8]) -> io::Result<()>;
	fn recv(&mut self) -> io::Result<Recv>;
	fn close(&mut self, code: u16);
}

pub fn ws_config() -> WebSocketConfig {
	WebSocketConfig {
		max_message_size: Some(MAX_WS_MESSAGE),
		max_frame_size: Some(MAX_WS_MESSAGE),
		..Default::default()
	}
}

impl<S: io::Read + io::Write> Link for WebSocket<S> {
	fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
		self.send(Message::Binary(bytes.to_vec()))
			.map_err(|e| io::Error::other(e.to_string()))
	}

	fn recv(&mut self) -> io::Result<Recv> {
		match self.read() {
			Ok(Message::Binary(b)) => Ok(Recv::Msg(b)),
			Ok(Message::Close(f)) => Ok(Recv::Closed(f.map(|f| u16::from(f.code)))),
			Ok(Message::Ping(_)) | Ok(Message::Pong(_)) | Ok(Message::Frame(_)) => Ok(Recv::Timeout),
			Ok(Message::Text(_)) => Err(io::Error::new(ErrorKind::InvalidData, "a text frame")),
			Err(tungstenite::Error::Io(e)) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(Recv::Timeout),
			Err(tungstenite::Error::ConnectionClosed) | Err(tungstenite::Error::AlreadyClosed) => Ok(Recv::Closed(None)),
			Err(e) => Err(io::Error::other(e.to_string())),
		}
	}

	fn close(&mut self, code: u16) {
		let _ = WebSocket::close(
			self,
			Some(CloseFrame {
				code: CloseCode::from(code),
				reason: "".into(),
			}),
		);
		let _ = self.flush();
	}
}

fn set_timeouts(s: &TcpStream) -> io::Result<()> {
	s.set_read_timeout(Some(Duration::from_millis(100)))?;
	s.set_write_timeout(Some(Duration::from_secs(10)))?;
	s.set_nodelay(true)
}

/// Connects to `url` (`ws://` or `wss://`, already normalized). TLS goes through rustls with the web PKI roots.
pub fn connect(url: &str) -> io::Result<WebSocket<MaybeTlsStream<TcpStream>>> {
	let (scheme, rest) = url
		.split_once("://")
		.ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "bad URL"))?;
	let authority = rest.split('/').next().unwrap_or_default();
	let port = if scheme == "wss" { 443 } else { 80 };
	let addr = if authority.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok()) && !authority.ends_with(']') {
		authority.to_string()
	} else {
		format!("{authority}:{port}")
	};
	let sock = addr
		.to_socket_addrs()?
		.next()
		.ok_or_else(|| io::Error::new(ErrorKind::NotFound, "the host has no address"))?;
	let tcp = TcpStream::connect_timeout(&sock, Duration::from_secs(10))?;
	tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
	// With no connector, tungstenite picks rustls with the web PKI roots for wss:// (feature rustls-tls-webpki-roots).
	let _ = rustls::crypto::ring::default_provider().install_default();
	let (ws, _resp) =
		tungstenite::client_tls_with_config(url, tcp, Some(ws_config()), None).map_err(|e| io::Error::other(e.to_string()))?;
	match ws.get_ref() {
		MaybeTlsStream::Plain(s) => set_timeouts(s)?,
		MaybeTlsStream::Rustls(s) => set_timeouts(s.get_ref())?,
		_ => {}
	}
	Ok(ws)
}
