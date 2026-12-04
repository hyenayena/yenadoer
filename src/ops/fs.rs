//! list, read and write inside an allowed folder, after the path rules, the rules files and (for write) the autorun guard.

use super::{args, ask, err, folder, Call, Ctx, OpResult};
use crate::confirm::clean;
use crate::guard::autorun::is_autorun;
use crate::limits::{CHUNK_MAX, READ_MAX, WRITE_MAX};
use crate::paths::{check_rel, resolve, Access};
use crate::proto::{ErrorCode, FromDoer};
use crate::rules::{verdict, Level};
use base64::Engine;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

fn mtime(m: &fs::Metadata) -> u64 {
	m.modified()
		.ok()
		.and_then(|t| t.duration_since(UNIX_EPOCH).ok())
		.map(|d| d.as_secs())
		.unwrap_or(0)
}

#[cfg(unix)]
fn mode_of(m: &fs::Metadata) -> u32 {
	use std::os::unix::fs::PermissionsExt;
	m.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn mode_of(_m: &fs::Metadata) -> u32 {
	0o644
}

fn root_of(ctx: &Ctx, name: &str) -> Result<PathBuf, (ErrorCode, String)> {
	let f = folder(ctx, name)?;
	fs::canonicalize(&f.path).map_err(|_| (ErrorCode::NotFound, "the allowed folder is gone".into()))
}

/// For a path that is not there, what `.yenarules` says about its name decides first: a closed path answers "closed"
/// whether or not something is there, so names under a closed folder cannot be probed. Missing, it could be a file or
/// a folder, so a rule for either closes it.
fn closed_if_missing(root: &Path, rel: &str, write: bool) -> Result<(), (ErrorCode, String)> {
	if rel.is_empty() {
		return Ok(());
	}
	let lex = root.join(rel);
	if fs::symlink_metadata(&lex).is_ok() {
		return Ok(());
	}
	let closed = [false, true].iter().any(|&is_dir| {
		let v = verdict(root, &lex, is_dir);
		v.read == Level::Deny || (write && v.write == Level::Deny)
	});
	if closed {
		return err(ErrorCode::Denied, "a .yenarules file closes that path");
	}
	Ok(())
}

fn read_rules(
	ctx: &Ctx,
	call: &Call,
	root: &Path,
	real: &Path,
	folder_name: &str,
	rel: &str,
	is_dir: bool,
) -> Result<(), (ErrorCode, String)> {
	let v = verdict(root, real, is_dir);
	match v.read {
		Level::Deny => err(ErrorCode::Denied, "a .yenarules file closes that path"),
		Level::Ask => ask(
			ctx,
			call,
			&format!(
				"Read {}/{}? .yenarules asks first (ask read).",
				clean(folder_name, 64),
				clean(rel, 200)
			),
		),
		Level::Free => Ok(()),
	}
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadArgs {
	folder: String,
	path: String,
	offset: Option<u64>,
	length: Option<u64>,
}

pub fn read(ctx: &Ctx, call: &Call) -> OpResult {
	let a: ReadArgs = args(&call.args)?;
	check_rel(&a.path)?;
	if a.path.is_empty() {
		return err(ErrorCode::Invalid, "read needs a file path");
	}
	let root = root_of(ctx, &a.folder)?;
	closed_if_missing(&root, &a.path, false)?;
	let real = resolve(&root, &a.path, Access::Read)?;
	let meta = fs::metadata(&real).map_err(|_| (ErrorCode::NotFound, "no such file".to_string()))?;
	if !meta.is_file() {
		return err(ErrorCode::Invalid, "that path is not a file");
	}
	read_rules(ctx, call, &root, &real, &a.folder, &a.path, false)?;
	let offset = a.offset.unwrap_or(0).min(meta.len());
	let want = a.length.unwrap_or(READ_MAX).min(READ_MAX).min(meta.len() - offset);
	let mut f = fs::File::open(&real).map_err(|e| (ErrorCode::Failed, e.to_string()))?;
	f.seek(SeekFrom::Start(offset)).map_err(|e| (ErrorCode::Failed, e.to_string()))?;
	let mut hash = Sha256::new();
	let (mut left, mut seq, mut sent) = (want, 0u64, 0u64);
	let mut buf = vec![0u8; CHUNK_MAX];
	while left > 0 {
		if call.cancelled() {
			return err(ErrorCode::Cancelled, "cancelled");
		}
		let n = f
			.read(&mut buf[..(left as usize).min(CHUNK_MAX)])
			.map_err(|e| (ErrorCode::Failed, e.to_string()))?;
		if n == 0 {
			break;
		}
		hash.update(&buf[..n]);
		if !call.out.send(FromDoer::Data {
			id: call.id.clone(),
			seq,
			b64: B64.encode(&buf[..n]),
		}) {
			return err(ErrorCode::Cancelled, "the connection is gone");
		}
		seq += 1;
		sent += n as u64;
		left -= n as u64;
	}
	Ok(
		json!({"size": meta.len(), "mtime": mtime(&meta), "mode": mode_of(&meta), "offset": offset, "bytes": sent, "eof": offset + sent >= meta.len(), "sha256": format!("{:x}", hash.finalize())}),
	)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteArgs {
	folder: String,
	path: String,
	size: u64,
	sha256: String,
	mode: String,
	mkdirs: Option<bool>,
}

fn collect(call: &Call, size: u64) -> Result<Vec<u8>, (ErrorCode, String)> {
	let mut data = Vec::with_capacity(size as usize);
	let mut expect = 0u64;
	loop {
		if call.cancelled() {
			return err(ErrorCode::Cancelled, "cancelled");
		}
		match call.data.recv_timeout(Duration::from_secs(60)) {
			Ok(chunk) => {
				if chunk.seq != expect {
					return err(ErrorCode::Invalid, "data chunks out of order");
				}
				expect += 1;
				data.extend_from_slice(&chunk.bytes);
				if data.len() as u64 > size {
					return err(ErrorCode::Invalid, "more data than the announced size");
				}
				if chunk.last {
					return Ok(data);
				}
			}
			Err(std::sync::mpsc::RecvTimeoutError::Timeout) => return err(ErrorCode::Invalid, "the upload stalled"),
			Err(_) => return err(ErrorCode::Cancelled, "the connection is gone"),
		}
	}
}

pub fn write(ctx: &Ctx, call: &Call) -> OpResult {
	let a: WriteArgs = args(&call.args)?;
	if !matches!(a.mode.as_str(), "create" | "replace" | "any") {
		return err(ErrorCode::Invalid, "mode is create, replace or any");
	}
	if a.size > WRITE_MAX {
		return err(ErrorCode::TooLarge, "at most 4 MiB per write");
	}
	let segs = check_rel(&a.path)?;
	if segs.is_empty() {
		return err(ErrorCode::Invalid, "write needs a file path");
	}
	let data = collect(call, a.size)?;
	if data.len() as u64 != a.size || format!("{:x}", Sha256::digest(&data)) != a.sha256.to_ascii_lowercase() {
		return err(ErrorCode::Invalid, "the size or sha256 does not match the data");
	}
	let root = root_of(ctx, &a.folder)?;
	closed_if_missing(&root, &a.path, true)?;
	let parent_rel = segs[..segs.len() - 1].join("/");
	if a.mkdirs == Some(true) {
		let mut cur = String::new();
		for s in &segs[..segs.len() - 1] {
			cur = if cur.is_empty() { (*s).to_string() } else { format!("{cur}/{s}") };
			let p = resolve(&root, &cur, Access::Write)?;
			if !p.exists() {
				if verdict(&root, &p, true).write == Level::Deny {
					return err(ErrorCode::Denied, "a .yenarules file closes that path");
				}
				fs::create_dir(&p).map_err(|e| (ErrorCode::Failed, e.to_string()))?;
			}
		}
	}
	if !parent_rel.is_empty() && !resolve(&root, &parent_rel, Access::List)?.is_dir() {
		return err(ErrorCode::NotFound, "the parent folder does not exist (use mkdirs)");
	}
	let real = resolve(&root, &a.path, Access::Write)?;
	let existing = fs::symlink_metadata(&real).ok();
	if existing.as_ref().is_some_and(|m| !m.is_file()) {
		return err(ErrorCode::Invalid, "that path is not a file");
	}
	match (a.mode.as_str(), &existing) {
		("create", Some(_)) => return err(ErrorCode::Exists, "the file exists"),
		("replace", None) => return err(ErrorCode::NotFound, "no such file to replace"),
		_ => {}
	}
	let v = verdict(&root, &real, false);
	match v.write {
		Level::Deny => return err(ErrorCode::Denied, "a .yenarules file closes that path"),
		Level::Ask => ask(
			ctx,
			call,
			&format!(
				"Write {}/{}? .yenarules asks first (ask write).",
				clean(&a.folder, 64),
				clean(&a.path, 200)
			),
		)?,
		Level::Free => {}
	}
	if is_autorun(&a.path) {
		ask(
			ctx,
			call,
			&format!(
				"Write {}/{}? It is an autorun file, run by builds or tools.",
				clean(&a.folder, 64),
				clean(&a.path, 200)
			),
		)?;
	}
	let dir = real.parent().ok_or((ErrorCode::Failed, "no parent".to_string()))?;
	let tmp = dir.join(format!(".yenadoer-{}.tmp", crate::fsutil::random_hex(6)));
	let keep_mode = existing.as_ref().map(mode_of);
	let res = (|| -> std::io::Result<()> {
		let mut o = fs::OpenOptions::new();
		o.write(true).create_new(true);
		#[cfg(unix)]
		{
			use std::os::unix::fs::OpenOptionsExt;
			o.mode(keep_mode.unwrap_or(0o644)).custom_flags(libc::O_NOFOLLOW);
		}
		let mut f = o.open(&tmp)?;
		f.write_all(&data)?;
		f.sync_all()?;
		drop(f);
		if let Some(m) = keep_mode {
			crate::fsutil::set_mode(&tmp, m)?;
		}
		fs::rename(&tmp, &real)
	})();
	if let Err(e) = res {
		let _ = fs::remove_file(&tmp);
		return err(ErrorCode::Failed, &e.to_string());
	}
	Ok(json!({"size": a.size, "created": existing.is_none()}))
}
