mod common;
use common::TempDir;
use yenadoer::rules::{parse, verdict, Level};

fn levels(t: &TempDir, rel: &str, is_dir: bool) -> String {
	let v = verdict(t.path(), &t.path().join(rel), is_dir);
	let s = |l: Level| match l {
		Level::Free => "free",
		Level::Ask => "ask",
		Level::Deny => "deny",
	};
	format!("{}/{}", s(v.read), s(v.write))
}

#[test]
fn parse_accepts_the_format_and_refuses_bad_lines_with_their_number() {
	assert!(
		parse("# c\n\n[deny read]  \r\n.env*  \r\n[ask read]\n[deny write]\n/x\n[ask write]\n**/.git/config\n[deny export]\n@**\n").is_ok()
	);
	for (text, problem, line) in [
		("[deny  read]\n", "unknown section", 1),
		("# c\nfoo\n[deny read]\n", "before any section", 2),
		("[deny read]\n!\n", "empty", 2),
		("[deny read]\n/\n", "empty", 2),
		("[deny read]\na\0b\n", "NUL", 2),
		("[deny read]\na/../b\n", "segments", 2),
		("[deny read]\n[ab\n", "closing", 2),
		("[deny read]\na**b\n", "whole path segment", 2),
		("[deny read]\nab\\\n", "backslash", 2),
	] {
		let (p, l) = parse(text).unwrap_err();
		assert!(p.contains(problem), "{text:?}: {p}");
		assert_eq!(l, Some(line), "{text:?}");
	}
	assert!(parse(&"[deny read]\n".repeat(2001)).unwrap_err().0.contains("2000"));
}

#[test]
fn glob_forms_match_like_gitignore() {
	let t = TempDir::new("rules-glob");
	t.put(".yenarules", "[deny read]\nsecret.txt\n/top.txt\nsub/inner.txt\n*.key\n/d/*\n?.x\n[ab].y\n[!ab].z\n\\#notes\nCaps.txt\nsecrets/\n[deny write]\n**/gen/out\n/lib/**\n/a/**/z.txt\n");
	for (rel, want) in [
		("secret.txt", "deny/deny"),
		("a/b/secret.txt", "deny/deny"),
		("top.txt", "deny/deny"),
		("a/top.txt", "free/free"),
		("sub/inner.txt", "deny/deny"),
		("x/sub/inner.txt", "free/free"),
		(".hidden.key", "deny/deny"),
		("d/.dot", "deny/deny"),
		("d/sub/file", "deny/deny"),
		("a.x", "deny/deny"),
		("ab.x", "free/free"),
		("a.y", "deny/deny"),
		("c.y", "free/free"),
		("c.z", "deny/deny"),
		("a.z", "free/free"),
		("#notes", "deny/deny"),
		("caps.txt", "free/free"),
		("Caps.txt", "deny/deny"),
		("secrets/k", "deny/deny"),
		("gen/out/f", "free/deny"),
		("x/y/gen/out", "free/deny"),
		("lib/a/b", "free/deny"),
		("a/z.txt", "free/deny"),
		("a/b/c/z.txt", "free/deny"),
		("b/z.txt", "free/free"),
	] {
		assert_eq!(levels(&t, rel, false), want, "{rel}");
	}
	assert_eq!(levels(&t, "secrets", true), "deny/deny");
	assert_eq!(
		levels(&t, "other/secrets", false),
		"free/free",
		"a trailing slash matches folders only"
	);
	assert_eq!(levels(&t, "lib", true), "free/free");
}

#[test]
fn sections_negation_and_nested_files() {
	let t = TempDir::new("rules-sections");
	t.put(".yenarules", "[deny read]\nr1\n.env*\n!.env.example\n*.log\n!keep.log\n*.log\n[ask read]\nr2\n[deny write]\nw1\nboth\nscripts/\n!scripts/x.sh\n[ask write]\nw2\nboth\nscripts/x.sh\n");
	t.put("sub/.yenarules", "[deny read]\n!r1\nnested\n");
	for (rel, want) in [
		("r1", "deny/deny"),
		("r2", "ask/free"),
		("w1", "free/deny"),
		("w2", "free/ask"),
		("both", "free/deny"),
		("scripts/x.sh", "free/ask"),
		("scripts/y.sh", "free/deny"),
		(".env", "deny/deny"),
		(".env.example", "free/free"),
		("keep.log", "deny/deny"),
		("sub/r1", "deny/deny"),
		("sub/nested", "deny/deny"),
		("nested", "free/free"),
	] {
		assert_eq!(levels(&t, rel, false), want, "{rel}");
	}
}

#[test]
fn rules_files_are_write_denied_and_a_malformed_one_closes_its_folder() {
	let t = TempDir::new("rules-bad");
	assert_eq!(levels(&t, ".yenarules", false), "free/deny");
	assert_eq!(levels(&t, "a/b/.yenarules", false), "free/deny");
	let file = t.put("broken/.yenarules", "[deny read]\nfine\n[oops]\n");
	let v = verdict(t.path(), &t.path().join("broken/anything.txt"), false);
	assert_eq!((v.read, v.write), (Level::Deny, Level::Deny));
	let m = v.malformed.unwrap();
	assert_eq!((m.file, m.line), (file, Some(3)));
	assert_eq!(levels(&t, "broken/.yenarules", false), "free/deny");
	assert_eq!(levels(&t, "outside.txt", false), "free/free");
	#[cfg(unix)]
	{
		t.put("real-rules", "[deny read]\nnothing\n");
		std::fs::create_dir_all(t.path().join("linked")).unwrap();
		std::os::unix::fs::symlink(t.path().join("real-rules"), t.path().join("linked/.yenarules")).unwrap();
		let v = verdict(t.path(), &t.path().join("linked/file.txt"), false);
		assert_eq!(v.read, Level::Deny);
		assert!(v.malformed.unwrap().problem.contains("not a regular file"));
	}
}
