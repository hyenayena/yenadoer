//! Every limit of protocol v1 (protocol/README.md) in one place.

pub const MAX_WS_MESSAGE: usize = 65_535;
pub const MAX_PLAINTEXT: usize = MAX_WS_MESSAGE - 16;
pub const MAX_HANDSHAKE_MESSAGE: usize = 1024;
pub const HANDSHAKE_SECS: u64 = 10;
pub const HELLO_SECS: u64 = 5;
pub const REKEY_MESSAGES: u64 = 4096;
pub const REKEY_SECS: u64 = 600;
pub const ACTIVE_CALLS: usize = 8;
pub const BASH_AT_ONCE: usize = 4;
pub const READ_MAX: u64 = 4 * 1024 * 1024;
pub const WRITE_MAX: u64 = 4 * 1024 * 1024;
pub const OUTPUT_MAX: u64 = 4 * 1024 * 1024;
pub const CHUNK_MAX: usize = 32 * 1024;
pub const EVENT_MAX: usize = 8 * 1024;
pub const COMMAND_MAX: usize = 64 * 1024;
pub const TIMEOUT_DEFAULT: u64 = 120;
pub const TIMEOUT_MAX: u64 = 1800;
// How long a question waits for the user's answer in Yena (Yena's own permission prompts wait 15 minutes).
pub const PROMPT_SECS: u64 = 900;
pub const OUT_QUEUE: usize = 256;
pub const SCAN_CARRY: usize = 512;
pub const CODE_TTL_SECS: u32 = 600;
// The longest a pairing code may live (`pair --ttl`); yena refuses a code that expires later than this ahead.
pub const CODE_TTL_MAX_SECS: u32 = 7 * 24 * 3600;
pub const PATH_MAX: usize = 4096;
pub const AUTORUN_CHANGED_MAX: usize = 20;
