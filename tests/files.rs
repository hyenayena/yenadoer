mod common;
use common::TempDir;
use std::path::PathBuf;
use yenadoer::config::{allow, AllowContext, Config, Store};
use yenadoer::paths::{check_rel, resolve, Access};
use yenadoer::proto::ErrorCode;

#[cfg(unix)]
fn mode(p: &std::path::Path) -> u32 {
	use std::os::unix::fs::PermissionsExt;
	std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn config_and_key_are_private_and_round_trip() {
	let t = TempDir::new("cfg");
	let store = Store::new(t.path().join("conf"));
	assert_eq!(store.load().unwrap(), Config::default());
	let c = Config {
		notify: true,
		..Default::default()
	};
	store.save(&c).unwrap();
	assert_eq!(store.load().unwrap(), c);
	let k = store.key_or_new().unwrap();
	assert_eq!(store.key().unwrap().unwrap().public, k.public);
	assert_eq!(format!("{k:?}"), "Key(..)");
	let k2 = store.new_key().unwrap();
	assert_ne!(k2.public, k.public);
	#[cfg(unix)]
	{
		assert_eq!(mode(&t.path().join("conf")), 0o700);
		assert_eq!(mode(&t.path().join("conf/config.json")), 0o600);
		assert_eq!(mode(&t.path().join("conf/key")), 0o600);
	}
	t.put(
		"conf/config.json",
		r#"{"v":1,"server":null,"pending":null,"folders":[],"notify":false,"extra":1}"#,
	);
	assert!(store.load().is_err(), "unknown keys are refused");
}

#[cfg(unix)]
#[test]
fn a_symlinked_config_dir_is_refused() {
	let t = TempDir::new("cfg-link");
	std::fs::create_dir_all(t.path().join("real")).unwrap();
	std::os::unix::fs::symlink(t.path().join("real"), t.path().join("conf")).unwrap();
	assert!(Store::new(t.path().join("conf")).load().is_err());
}

#[test]
fn allow_refuses_home_its_parents_system_and_secret_dirs_and_overlap() {
	let t = TempDir::new("allow");
	let home = t.path().join("home");
	let proj = home.join("src/web");
	std::fs::create_dir_all(&proj).unwrap();
	std::fs::create_dir_all(home.join(".ssh/keys")).unwrap();
	std::fs::create_dir_all(home.join("work/secrets/x")).unwrap();
	let conf = home.join(".config/yenadoer");
	std::fs::create_dir_all(&conf).unwrap();
	let protected = vec![conf.clone()];
	let sys = t.path().join("sys");
	std::fs::create_dir_all(&sys).unwrap();
	let sys = std::fs::canonicalize(&sys).unwrap();
	let sys_text = sys.to_string_lossy().into_owned();
	let ctx = AllowContext {
		home: Some(&home),
		protected: &protected,
		system: &[sys_text.as_str()],
	};
	let mut c = Config::default();
	let f = allow(&mut c, &proj, None, true, false, &ctx).unwrap();
	assert_eq!((f.name.as_str(), f.net, f.confirm), ("web", true, false));
	for (dir, why) in [
		(PathBuf::from("/"), "whole disk"),
		(home.clone(), "home"),
		(t.path().to_path_buf(), "home"),
		(home.join(".ssh/keys"), "secrets"),
		(home.join("work/secrets/x"), "secrets"),
		(conf.clone(), "doer's own"),
		(home.join(".config"), "doer's own"),
		(proj.join("inner"), "does not exist"),
		(sys.clone(), "system"),
	] {
		let err = allow(&mut c, &dir, Some("x"), false, false, &ctx).unwrap_err();
		assert!(err.contains(why), "{}: {err}", dir.display());
	}
	std::fs::create_dir_all(proj.join("inner")).unwrap();
	assert!(allow(&mut c, &proj.join("inner"), Some("x"), false, false, &ctx)
		.unwrap_err()
		.contains("overlaps"));
	assert!(allow(&mut c, &home.join("src"), Some("x"), false, false, &ctx)
		.unwrap_err()
		.contains("overlaps"));
	std::fs::create_dir_all(home.join("other")).unwrap();
	assert!(allow(&mut c, &home.join("other"), Some("web"), false, false, &ctx)
		.unwrap_err()
		.contains("already allowed"));
	assert!(allow(&mut c, &home.join("other"), Some("bad name"), false, false, &ctx)
		.unwrap_err()
		.contains("not a usable"));
}

#[test]
fn relative_paths_stay_inside_the_folder() {
	let t = TempDir::new("paths");
	let root = t.path().join("f");
	t.put("f/a/b.txt", "x");
	t.put("f/.env", "x");
	t.put("f/.git/hooks/pre-commit", "x");
	t.put("outside.txt", "x");
	assert!(check_rel("").unwrap().is_empty());
	for bad in ["/abs", "a//b", "a/./b", "a/../b", "..", "a\0b"] {
		assert_eq!(check_rel(bad).unwrap_err().0, ErrorCode::Invalid, "{bad}");
	}
	assert_eq!(
		resolve(&root, "a/b.txt", Access::Read).unwrap(),
		std::fs::canonicalize(root.join("a/b.txt")).unwrap()
	);
	assert_eq!(resolve(&root, "a/new.txt", Access::Write).unwrap().file_name().unwrap(), "new.txt");
	assert_eq!(resolve(&root, "a/missing.txt", Access::Read).unwrap_err().0, ErrorCode::NotFound);
	assert_eq!(resolve(&root, ".env", Access::Read).unwrap_err().0, ErrorCode::Denied);
	assert_eq!(
		resolve(&root, ".ENV", Access::Read).unwrap_err().0,
		ErrorCode::Denied,
		"case-insensitive"
	);
	assert_eq!(
		resolve(&root, ".git/hooks/pre-commit", Access::Write).unwrap_err().0,
		ErrorCode::Denied
	);
	assert!(resolve(&root, ".git/hooks/pre-commit", Access::Read).is_ok());
	assert_eq!(resolve(&root, ".yenarules", Access::Write).unwrap_err().0, ErrorCode::Denied);
	#[cfg(unix)]
	{
		use std::os::unix::fs::symlink;
		symlink(t.path().join("outside.txt"), root.join("out-file")).unwrap();
		symlink(t.path(), root.join("out-dir")).unwrap();
		symlink(root.join("a/b.txt"), root.join("in-file")).unwrap();
		assert_eq!(resolve(&root, "out-file", Access::Read).unwrap_err().0, ErrorCode::Denied);
		assert_eq!(
			resolve(&root, "out-dir/outside.txt", Access::Read).unwrap_err().0,
			ErrorCode::Denied
		);
		assert!(resolve(&root, "in-file", Access::Read).is_ok());
		assert_eq!(
			resolve(&root, "in-file", Access::Write).unwrap_err().0,
			ErrorCode::Denied,
			"never writes through a symlink"
		);
		let fifo = root.join("pipe");
		let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
		assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
		assert_eq!(resolve(&root, "pipe", Access::Read).unwrap_err().0, ErrorCode::Denied);
	}
}

#[test]
fn windows_system_folders_match_canonical_paths_by_component() {
	use yenadoer::config::windows_system;
	let roots: Vec<String> = ["c:\\windows", "c:\\program files", "D:\\Apps"]
		.iter()
		.map(|s| s.to_string())
		.collect();
	for p in [
		r"\\?\C:\Windows",
		r"\\?\C:\WINDOWS\System32",
		r"C:\Program Files\x",
		r"\\?\d:\apps\tool",
	] {
		assert!(windows_system(p, &roots), "{p}");
	}
	for p in [r"\\?\C:\WindowsApps2", r"\\?\C:\Users\me\src", r"C:\Program Files Extra"] {
		assert!(!windows_system(p, &roots), "{p}");
	}
}
