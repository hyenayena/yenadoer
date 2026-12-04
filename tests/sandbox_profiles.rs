use std::path::PathBuf;
use yenadoer::guard::autorun::is_autorun;
use yenadoer::sandbox::{bwrap, seatbelt, CommandSpec};

fn spec() -> CommandSpec {
	CommandSpec {
		folder: PathBuf::from("/work/we\"ird) (deny default"),
		tmp: PathBuf::from("/tmp/t"),
		home: PathBuf::from("/home/u"),
		secret_dirs: vec![PathBuf::from("/home/u/.ssh")],
		rule_masks: vec![PathBuf::from("/work/x/.env")],
		write_denies: vec![PathBuf::from("/work/x/package.json")],
		rules: vec![],
		command: "true".into(),
		..Default::default()
	}
}

#[test]
fn the_seatbelt_profile_holds_no_path_text_and_denies_by_default() {
	let s = spec();
	let (p, params) = seatbelt::profile(&s);
	assert!(p.starts_with("(version 1)\n(deny default)"));
	assert!(
		!p.contains("we\"ird") && !p.contains("/home/u") && !p.contains("/work/x"),
		"paths only as parameters"
	);
	assert!(params.iter().any(|(k, v)| k == "FOLDER" && v.contains("we\"ird")));
	assert!(!p.contains("network-outbound"), "no network without net");
	assert!(p.contains(&seatbelt::autorun_regexes()[0]));
	let mut lifted = spec();
	lifted.autorun_writable = true;
	lifted.net = true;
	let (p2, _) = seatbelt::profile(&lifted);
	assert!(!p2.contains(&seatbelt::autorun_regexes()[0]), "autorun denies lifted");
	assert!(p2.contains(&seatbelt::write_protected_regexes()[0]), "protected names never lifted");
	assert!(p2.contains("network-outbound"));
}

#[test]
fn the_bwrap_argv_isolates_and_shares_the_network_only_with_net() {
	let a: Vec<String> = bwrap::argv(&spec()).iter().map(|s| s.to_string_lossy().into_owned()).collect();
	assert!(a.contains(&"--unshare-all".to_string()) && a.contains(&"--die-with-parent".to_string()));
	assert!(!a.contains(&"--share-net".to_string()));
	let home_tmpfs = a.windows(2).position(|w| w[0] == "--tmpfs" && w[1] == "/home/u").unwrap();
	let folder_bind = a.windows(2).position(|w| w[0] == "--bind" && w[1].starts_with("/work/we")).unwrap();
	assert!(home_tmpfs < folder_bind, "home hidden before the folder is bound");
	let mut n = spec();
	n.net = true;
	assert!(bwrap::argv(&n).iter().any(|s| s == "--share-net"));
}

#[test]
fn autorun_paths_are_recognised() {
	for p in [
		"package.json",
		"a/b/Makefile",
		"x.mk",
		"docker-compose.dev.yml",
		".github/workflows/ci.yml",
		".vscode",
		".git/info/attributes",
		".cargo/config.toml",
		"sub/.envrc",
		"build.rs",
	] {
		assert!(is_autorun(p), "{p}");
	}
	for p in ["src/main.rs", "README.md", "packages.json", "config.toml", "docs/makefile.md"] {
		assert!(!is_autorun(p), "{p}");
	}
}
