//! The folder's `.yenarules` files, a port of modules/rules/src/engine.ts (the same format and verdicts).
//! `@` lines (a module's data folder on yena) are accepted and ignored: there is no yena data on a machine.

use regex::Regex;
use std::fs;
use std::path::{Path, PathBuf};

pub const RULES_FILE: &str = ".yenarules";
pub const RULES_MAX_BYTES: u64 = 64 * 1024;
pub const RULES_MAX_LINES: usize = 2000;
const SECTIONS: [&str; 5] = ["deny read", "ask read", "deny write", "ask write", "deny export"];
const DENY_READ: usize = 0;
const ASK_READ: usize = 1;
const DENY_WRITE: usize = 2;
const ASK_WRITE: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
	Free,
	Ask,
	Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
	pub file: PathBuf,
	pub line: Option<usize>,
	pub problem: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
	pub read: Level,
	pub write: Level,
	pub malformed: Option<Problem>,
	pub rules_file: bool,
}

impl Verdict {
	const FREE: Verdict = Verdict {
		read: Level::Free,
		write: Level::Free,
		malformed: None,
		rules_file: false,
	};
}

#[derive(Debug)]
struct Line {
	neg: bool,
	folder_only: bool,
	anchored: bool,
	re: Regex,
	// The same pattern in POSIX extended syntax for a Seatbelt profile, or why it cannot be written there exactly.
	ere: Result<String, String>,
}

#[derive(Debug, Default)]
pub struct Sections([Vec<Line>; 5]);

fn escape(c: char) -> String {
	regex::escape(&c.to_string())
}

fn glob_segment(seg: &str) -> Result<String, String> {
	let c: Vec<char> = seg.chars().collect();
	let mut src = String::new();
	let mut i = 0;
	while i < c.len() {
		match c[i] {
			'\\' => {
				i += 1;
				let n = c.get(i).ok_or("a pattern cannot end with a backslash")?;
				src += &escape(*n);
			}
			'*' => {
				while c.get(i + 1) == Some(&'*') {
					i += 1;
				}
				src += "[^/]*";
			}
			'?' => src += "[^/]",
			'[' => {
				let mut j = i + 1;
				let mut neg = false;
				if matches!(c.get(j), Some('!') | Some('^')) {
					neg = true;
					j += 1;
				}
				let mut body = String::new();
				let mut first = true;
				while j < c.len() {
					let d = c[j];
					if d == ']' && !first {
						break;
					}
					first = false;
					if matches!(d, '\\' | '[' | ']' | '^') {
						body.push('\\');
					}
					body.push(d);
					j += 1;
				}
				if j >= c.len() || body.is_empty() {
					return Err("a \"[\" has no closing \"]\"".into());
				}
				src += &format!("[{}{body}]", if neg { "^" } else { "" });
				i = j;
			}
			ch => src += &escape(ch),
		}
		i += 1;
	}
	Ok(src)
}

fn ere_escape(c: char) -> String {
	if ".[]()*+?{}|^$\\".contains(c) {
		format!("\\{c}")
	} else {
		c.to_string()
	}
}

/// One glob segment as POSIX extended regex; Err when it cannot be written there exactly (a profile is a quoted
/// literal, and inside POSIX brackets `\`, `[`, `]` and `^` mean other things than in the rules' own brackets).
fn glob_segment_ere(seg: &str) -> Result<String, String> {
	let c: Vec<char> = seg.chars().collect();
	let mut src = String::new();
	let mut i = 0;
	while i < c.len() {
		match c[i] {
			'"' => return Err("a quote".into()),
			ch if ch.is_control() => return Err("a control character".into()),
			'\\' => {
				i += 1;
				let n = *c.get(i).ok_or("a trailing backslash")?;
				if n == '"' || n.is_control() {
					return Err("a quote".into());
				}
				src += &ere_escape(n);
			}
			'*' => {
				while c.get(i + 1) == Some(&'*') {
					i += 1;
				}
				src += "[^/]*";
			}
			'?' => src += "[^/]",
			'[' => {
				let mut j = i + 1;
				let mut neg = false;
				if matches!(c.get(j), Some('!') | Some('^')) {
					neg = true;
					j += 1;
				}
				let mut body = String::new();
				let mut first = true;
				while j < c.len() {
					let d = c[j];
					if d == ']' && !first {
						break;
					}
					first = false;
					if matches!(d, '\\' | '[' | ']' | '^' | '"') || d.is_control() {
						return Err(format!("{d:?} inside [ ]"));
					}
					body.push(d);
					j += 1;
				}
				if j >= c.len() || body.is_empty() {
					return Err("an unclosed [".into());
				}
				src += &format!("[{}{body}]", if neg { "^" } else { "" });
				i = j;
			}
			ch => src += &ere_escape(ch),
		}
		i += 1;
	}
	Ok(src)
}

/// The pattern's segments joined as `compile_line` does, with `seg` for one segment and `open` for a group.
fn assemble(flat: &[&str], anchored: bool, data: bool, open: &str, seg: impl Fn(&str) -> Result<String, String>) -> Result<String, String> {
	if !anchored {
		return if flat[0] == "**" { Ok(".*".into()) } else { seg(flat[0]) };
	}
	let mut src = String::new();
	let mut need_slash = false;
	for (i, s) in flat.iter().enumerate() {
		let (first, last) = (i == 0, i + 1 == flat.len());
		if *s == "**" {
			src += &if first && last {
				".*".to_string()
			} else if first {
				format!("{open}.*/)?")
			} else if last {
				if data {
					format!("{open}/.*)?")
				} else {
					"/.*".to_string()
				}
			} else {
				format!("/{open}.*/)?")
			};
			need_slash = false;
			continue;
		}
		if need_slash {
			src.push('/');
		}
		src += &seg(s)?;
		need_slash = true;
	}
	Ok(src)
}

/// Returns None for an `@` line (ignored on a machine).
fn compile_line(text: &str) -> Result<Option<Line>, String> {
	let mut p = text;
	let mut neg = false;
	if !p.starts_with("\\#") && !p.starts_with("\\!") && p.starts_with('!') {
		neg = true;
		p = &p[1..];
	}
	let data = p.starts_with('@');
	if data {
		if p.starts_with("@/") {
			return Err("\"@\" is followed by a path relative to the data folder, not by \"/\"".into());
		}
		p = &p[1..];
	}
	if p.is_empty() {
		return Err("the pattern is empty".into());
	}
	let folder_only = p.ends_with('/');
	let mut anchored = data || p.starts_with('/');
	let segs: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
	if segs.is_empty() {
		return Err("the pattern is empty".into());
	}
	if segs.len() > 1 {
		anchored = true;
	}
	if segs.iter().any(|s| *s == "." || *s == "..") {
		return Err("\".\" and \"..\" segments are not allowed".into());
	}
	if segs.iter().any(|s| *s != "**" && s.contains("**")) {
		return Err("\"**\" must be a whole path segment".into());
	}
	let mut flat: Vec<&str> = vec![];
	for s in segs {
		if !(s == "**" && flat.last() == Some(&"**")) {
			flat.push(s);
		}
	}
	let src = assemble(&flat, anchored, data, "(?:", glob_segment)?;
	let ere = assemble(&flat, anchored, data, "(", glob_segment_ere);
	if data {
		return Ok(None);
	}
	let re = Regex::new(&format!("(?s)^{src}$")).map_err(|_| "an invalid pattern".to_string())?;
	Ok(Some(Line {
		neg,
		folder_only,
		anchored,
		re,
		ere,
	}))
}

pub fn parse(text: &str) -> Result<Sections, (String, Option<usize>)> {
	let lines: Vec<&str> = text.split('\n').collect();
	if lines.len() > RULES_MAX_LINES + 1 {
		return Err((format!("more than {RULES_MAX_LINES} lines"), None));
	}
	let mut sections = Sections::default();
	let mut current: Option<usize> = None;
	for (i, raw) in lines.iter().enumerate() {
		let n = i + 1;
		let t = raw.trim_end_matches([' ', '\r']);
		if t.contains('\0') {
			return Err(("a NUL character".into(), Some(n)));
		}
		if t.is_empty() || t.starts_with('#') {
			continue;
		}
		if t.starts_with('[') && t.ends_with(']') && !t[1..t.len() - 1].contains(']') {
			let name = &t[1..t.len() - 1];
			current = Some(
				SECTIONS
					.iter()
					.position(|s| *s == name)
					.ok_or(("unknown section header".to_string(), Some(n)))?,
			);
			continue;
		}
		let section = current.ok_or(("a pattern before any section header".to_string(), Some(n)))?;
		if let Some(line) = compile_line(t).map_err(|e| (e, Some(n)))? {
			sections.0[section].push(line);
		}
	}
	Ok(sections)
}

fn line_matches(line: &Line, segs: &[&str], is_dir: bool) -> bool {
	for k in 1..=segs.len() {
		if line.folder_only && k == segs.len() && !is_dir {
			continue;
		}
		let text = if line.anchored {
			segs[..k].join("/")
		} else {
			segs[k - 1].to_string()
		};
		if line.re.is_match(&text) {
			return true;
		}
	}
	false
}

fn decide(lines: &[Line], segs: &[&str], is_dir: bool) -> bool {
	let mut inside = false;
	for l in lines {
		if line_matches(l, segs, is_dir) {
			inside = !l.neg;
		}
	}
	inside
}

enum Loaded {
	None,
	Ok(Sections),
	Bad(String, Option<usize>),
}

fn load(file: &Path) -> Loaded {
	let meta = match fs::symlink_metadata(file) {
		Ok(m) => m,
		Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Loaded::None,
		Err(_) => return Loaded::Bad("unreadable".into(), None),
	};
	if !meta.is_file() {
		return Loaded::Bad("not a regular file".into(), None);
	}
	if meta.len() > RULES_MAX_BYTES {
		return Loaded::Bad(format!("larger than {RULES_MAX_BYTES} bytes"), None);
	}
	let Ok(bytes) = fs::read(file) else {
		return Loaded::Bad("unreadable".into(), None);
	};
	let Ok(text) = String::from_utf8(bytes) else {
		return Loaded::Bad("not valid UTF-8".into(), None);
	};
	match parse(&text) {
		Ok(s) => Loaded::Ok(s),
		Err((p, l)) => Loaded::Bad(p, l),
	}
}

/// The verdict for `target` (a real path inside `root`, which may not exist yet): files from the root down to its folder.
pub fn verdict(root: &Path, target: &Path, is_dir: bool) -> Verdict {
	let Ok(rel) = target.strip_prefix(root) else { return Verdict::FREE };
	let segs: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
	let mut hits = [false; 5];
	let mut malformed: Option<Problem> = None;
	if !segs.is_empty() {
		let mut folder = root.to_path_buf();
		for depth in 0..segs.len() {
			if depth > 0 {
				folder.push(&segs[depth - 1]);
			}
			let file = folder.join(RULES_FILE);
			match load(&file) {
				Loaded::None => {}
				Loaded::Bad(problem, line) => {
					if target != file {
						hits[DENY_READ] = true;
						malformed.get_or_insert(Problem { file, line, problem });
					}
				}
				Loaded::Ok(sections) => {
					let below: Vec<&str> = segs[depth..].iter().map(String::as_str).collect();
					for (i, lines) in sections.0.iter().enumerate() {
						if decide(lines, &below, is_dir) {
							hits[i] = true;
						}
					}
				}
			}
		}
	}
	let read = if hits[DENY_READ] {
		Level::Deny
	} else if hits[ASK_READ] {
		Level::Ask
	} else {
		Level::Free
	};
	let mut write = if hits[DENY_READ] || hits[DENY_WRITE] {
		Level::Deny
	} else if hits[ASK_WRITE] {
		Level::Ask
	} else {
		Level::Free
	};
	let rules_file = target.file_name().is_some_and(|n| n == RULES_FILE);
	if rules_file {
		write = Level::Deny;
	}
	Verdict {
		read,
		write,
		malformed: if hits[DENY_READ] { malformed } else { None },
		rules_file,
	}
}

/// A path bash may not touch, for a Seatbelt profile: `read` closes reading and writing, otherwise only writing.
/// Denied when `regex` matches and none of `except` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbplRule {
	pub read: bool,
	pub regex: String,
	pub except: Vec<String>,
}

/// The rules of one `.yenarules` file in `dir` (a real path) as Seatbelt rules. `ask` sections count as `deny`: bash
/// cannot stop to ask, so a command never touches those paths (doer read and write still ask). As in `decide`, within
/// a section the last matching line wins, so a pattern denies unless a later `!` pattern of that section matches.
/// A file that does not parse closes its whole folder, as `verdict` does. Err when a pattern cannot be written exactly.
pub fn sbpl_rules(dir: &Path, text: &str) -> Result<Vec<SbplRule>, String> {
	let d = dir.to_string_lossy();
	if d.contains('"') || d.chars().any(char::is_control) {
		return Err(format!("{d}: a folder name with a quote or control character"));
	}
	let base: String = d.chars().map(ere_escape).collect();
	let sections = match parse(text) {
		Ok(s) => s,
		Err(_) => {
			return Ok(vec![SbplRule {
				read: true,
				regex: format!("^{base}(/.*)?$"),
				except: vec![],
			}])
		}
	};
	let full = |l: &Line| -> Result<String, String> {
		let ere = l
			.ere
			.clone()
			.map_err(|e| format!("{d}/{RULES_FILE}: a pattern bash cannot apply ({e})"))?;
		let place = if l.anchored {
			format!("^{base}/{ere}")
		} else {
			format!("^{base}/(.*/)?{ere}")
		};
		// An exception for a folder only (`!name/`) must not reopen a file of that name: it covers what is inside.
		Ok(if l.neg && l.folder_only {
			format!("{place}/.*$")
		} else {
			format!("{place}(/.*)?$")
		})
	};
	let mut out = vec![];
	for (i, lines) in sections.0.iter().enumerate() {
		let read = match i {
			DENY_READ | ASK_READ => true,
			DENY_WRITE | ASK_WRITE => false,
			_ => continue,
		};
		for (k, l) in lines.iter().enumerate() {
			if l.neg {
				continue;
			}
			let except = lines[k + 1..].iter().filter(|e| e.neg).map(&full).collect::<Result<Vec<_>, _>>()?;
			out.push(SbplRule {
				read,
				regex: full(l)?,
				except,
			});
		}
	}
	Ok(out)
}

/// Every `.yenarules` under `root` (real path), not following symlinks and skipping `.git` and `node_modules`.
/// Err past `max` entries: then the rules cannot all be known.
pub fn rules_files(root: &Path, max: usize) -> Result<Vec<PathBuf>, String> {
	let mut out = vec![];
	let mut stack = vec![root.to_path_buf()];
	let mut seen = 0usize;
	while let Some(dir) = stack.pop() {
		let Ok(rd) = fs::read_dir(&dir) else { continue };
		for e in rd.filter_map(Result::ok) {
			seen += 1;
			if seen > max {
				return Err(format!("the folder holds more than {max} entries"));
			}
			let name = e.file_name();
			let Ok(ft) = e.file_type() else { continue };
			if ft.is_dir() {
				if name != ".git" && name != "node_modules" {
					stack.push(e.path());
				}
			} else if ft.is_file() && name == RULES_FILE {
				out.push(e.path());
			}
		}
	}
	out.sort();
	Ok(out)
}
