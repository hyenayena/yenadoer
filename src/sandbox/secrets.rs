//! One list of secret names and dirs for path checks and both sandboxes.

/// File and folder names that hold secrets: never read or written through the doer, hidden from bash.
pub fn is_secret_name(name: &str) -> bool {
	let n = name.to_ascii_lowercase();
	if n.starts_with(".env") {
		return !matches!(n.as_str(), ".env.example" | ".env.sample" | ".env.template");
	}
	if ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"].iter().any(|p| n.starts_with(p)) {
		return !n.ends_with(".pub");
	}
	[".pem", ".key", ".p12", ".pfx"].iter().any(|e| n.ends_with(e))
		|| matches!(
			n.as_str(),
			".netrc" | ".npmrc" | "secrets" | "credentials.json" | ".pypirc" | ".git-credentials"
		)
}

/// Dirs and files under the home dir that bash never sees (relative to home).
pub const HOME_SECRET_DIRS: &[&str] = &[
	".ssh",
	".aws",
	".azure",
	".config/gcloud",
	".kube",
	".docker",
	".gnupg",
	".password-store",
	".config/gh",
	".cargo/credentials",
	".cargo/credentials.toml",
	".npmrc",
	".netrc",
	".git-credentials",
	".pypirc",
	".bash_history",
	".zsh_history",
	".local/share/fish/fish_history",
	"Library/Keychains",
	"Library/Cookies",
	"Library/Safari",
	"Library/Mail",
	"Library/Messages",
	"Library/Application Support/Google/Chrome",
	"Library/Application Support/Firefox",
	"Library/Application Support/BraveSoftware",
	"Library/Application Support/Microsoft Edge",
	".mozilla",
	".config/google-chrome",
	".config/chromium",
	".thunderbird",
];

/// Toolchains bash may read under home (read only).
pub const HOME_TOOLCHAINS: &[&str] = &[
	".cargo/bin",
	".rustup",
	".nvm",
	".volta",
	".pyenv",
	".local/bin",
	".local/share/mise",
	".asdf",
	"go/bin",
	".bun",
	".deno",
	".sdkman",
];

pub const SYSTEM_SECRET_DIRS: &[&str] = &["/Library/Keychains"];

/// Names the doer never writes (the person at the machine edits them): the rules files, git hooks and config, direnv files.
pub fn is_write_protected(segs: &[&str]) -> bool {
	let low: Vec<String> = segs.iter().map(|s| s.to_ascii_lowercase()).collect();
	low.iter().any(|s| s == ".yenarules" || s == ".envrc" || s == ".yena")
		|| low.windows(2).any(|w| w[0] == ".git" && (w[1] == "hooks" || w[1] == "config"))
}
