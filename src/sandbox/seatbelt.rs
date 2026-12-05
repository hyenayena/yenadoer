//! The macOS sandbox profile (SBPL) for one bash command. Pure. Paths enter as parameters, except in the regexes of
//! `.yenarules` rules, which hold the folder's real path escaped (a quote or control character there is refused).
//! In SBPL a later rule wins over an earlier one, so every deny comes after the allows it narrows.
//! The base `(deny default)` shape follows anthropics/sandbox-runtime (Apache-2.0; see NOTICE).

use super::secrets::HOME_TOOLCHAINS;
use super::CommandSpec;

fn ci(s: &str) -> String {
	s.chars()
		.map(|c| {
			if c.is_ascii_alphabetic() {
				format!("[{}{}]", c.to_ascii_lowercase(), c.to_ascii_uppercase())
			} else if ".+()|[]{}^$*?\\".contains(c) {
				format!("\\{c}")
			} else {
				c.to_string()
			}
		})
		.collect()
}

/// Regexes (SBPL, POSIX extended) of paths bash never writes inside the folder.
pub fn write_protected_regexes() -> Vec<String> {
	vec![
		format!("/{}$", ci(".yenarules")),
		format!("/{}(/|$)", ci(".git/hooks")),
		format!("/{}$", ci(".git/config")),
		format!("/{}$", ci(".envrc")),
		format!("/{}(/|$)", ci(".yena")),
	]
}

pub fn autorun_regexes() -> Vec<String> {
	let names = [
		"package.json",
		"makefile",
		"gnumakefile",
		"build.rs",
		"cargo.toml",
		"pyproject.toml",
		"setup.py",
		"setup.cfg",
		"tox.ini",
		"noxfile.py",
		"conftest.py",
		"dockerfile",
		"containerfile",
		"compose.yml",
		"compose.yaml",
		"justfile",
		".justfile",
		"taskfile.yml",
		"taskfile.yaml",
		"rakefile",
		"gemfile",
		"build.gradle",
		"build.gradle.kts",
		"settings.gradle",
		"settings.gradle.kts",
		"gradlew",
		"pom.xml",
		"cmakelists.txt",
		"meson.build",
		".pre-commit-config.yaml",
		"lefthook.yml",
		".gitattributes",
		".gitmodules",
		".yarnrc",
		".yarnrc.yml",
		".pnpmfile.cjs",
		".bashrc",
		".bash_profile",
		".profile",
		".zshrc",
		".zshenv",
		".zprofile",
	];
	let mut out: Vec<String> = names.iter().map(|n| format!("/{}$", ci(n))).collect();
	for d in [".github", ".vscode", ".idea", ".devcontainer", ".husky", ".git/info"] {
		out.push(format!("/{}(/|$)", ci(d)));
	}
	out.push(format!("{}$", ci(".mk")));
	out.push(format!("/{}[^/]*\\.{}$", ci("docker-compose"), "[yY][aA]?[mM][lL]"));
	out.push(format!("/{}(\\.{})?$", ci(".cargo/config"), ci("toml")));
	out
}

// A #"…" literal is a raw regex: backslashes stay as they are, only a quote would end it (none of ours holds one).
fn esc(s: &str) -> String {
	s.replace('"', "")
}

/// The profile text and its parameters (name, value) for `sandbox-exec -D name=value`.
pub fn profile(spec: &CommandSpec) -> (String, Vec<(String, String)>) {
	let mut params: Vec<(String, String)> = vec![
		("FOLDER".into(), spec.folder.to_string_lossy().into_owned()),
		("TMP".into(), spec.tmp.to_string_lossy().into_owned()),
		("HOME".into(), spec.home.to_string_lossy().into_owned()),
	];
	let mut p = String::from("(version 1)\n(deny default)\n");
	p += "(allow process-exec process-fork)\n(allow signal (target same-sandbox))\n(allow process-info* (target same-sandbox))\n";
	p += "(allow sysctl-read)\n(allow file-read-metadata)\n(allow pseudo-tty)\n(allow file-ioctl)\n";
	p += "(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\") (global-name \"com.apple.system.notification_center\") (global-name \"com.apple.logd\") (global-name \"com.apple.system.logger\"))\n";
	p += "(allow ipc-posix-shm-read-data ipc-posix-shm-read-metadata (ipc-posix-name \"apple.shm.notification_center\"))\n";
	// Reads: the whole system, minus every home and volume, plus the folder, the temp dir and the toolchains; secrets denied last.
	p += "(allow file-read*)\n(deny file-read* (subpath \"/Users\") (subpath \"/Volumes\") (subpath (param \"HOME\")))\n";
	p += "(allow file-read* (subpath (param \"FOLDER\")) (subpath (param \"TMP\")))\n";
	for (i, t) in HOME_TOOLCHAINS.iter().enumerate() {
		let name = format!("T_{i}");
		params.push((name.clone(), spec.home.join(t).to_string_lossy().into_owned()));
		p += &format!("(allow file-read* (subpath (param \"{name}\")))\n");
	}
	p += "(allow file-write* (subpath (param \"FOLDER\")) (subpath (param \"TMP\")) (literal \"/dev/null\") (literal \"/dev/zero\") (regex #\"^/dev/fd/\") (literal \"/dev/dtracehelper\") (literal \"/dev/tty\"))\n";
	// Denies from here on: after the write allow above, or it would open them for writing again.
	for (i, s) in spec.secret_dirs.iter().chain(spec.rule_masks.iter()).enumerate() {
		let name = format!("R_{i}");
		params.push((name.clone(), s.to_string_lossy().into_owned()));
		p += &format!("(deny file-read* file-write* (subpath (param \"{name}\")))\n");
	}
	for r in &spec.rules {
		let ops = if r.read { "file-read* file-write*" } else { "file-write*" };
		let hit = format!("(regex #\"{}\")", esc(&r.regex));
		if r.except.is_empty() {
			p += &format!("(deny {ops} {hit})\n");
		} else {
			let except: Vec<String> = r.except.iter().map(|e| format!("(regex #\"{}\")", esc(e))).collect();
			p += &format!(
				"(deny {ops} (require-all {hit} (require-not (require-any {}))))\n",
				except.join(" ")
			);
		}
	}
	for (i, w) in spec.write_denies.iter().enumerate() {
		let name = format!("W_{i}");
		params.push((name.clone(), w.to_string_lossy().into_owned()));
		p += &format!("(deny file-write* (subpath (param \"{name}\")))\n");
	}
	let mut regexes = write_protected_regexes();
	if !spec.autorun_writable {
		regexes.extend(autorun_regexes());
	}
	for r in regexes {
		p += &format!(
			"(deny file-write* (require-all (subpath (param \"FOLDER\")) (regex #\"{}\")))\n",
			esc(&r)
		);
	}
	if spec.net {
		p += "(allow network-outbound (remote ip))\n(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))\n(allow system-socket)\n";
	}
	(p, params)
}
