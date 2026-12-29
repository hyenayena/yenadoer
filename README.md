# yenadoer

The program on your machine that lets a yena server work in folders you allow: it connects out to yena, and yena can read and write files there and run commands in a sandbox. Nothing else on the machine is reachable, and doers never talk to each other.
The wire format is in `protocol/README.md`; the yena side is the `doer` module of yena (https://github.com/hyenayena/doer), which keeps the same protocol files.

## Install
- A release: download `yenadoer-v<version>-<target>`, `SHA256SUMS` and `SHA256SUMS.sig` from the GitHub release, check the signature with [`release/release-key.pub`](release/release-key.pub) (OpenSSL 3: `base64 -d SHA256SUMS.sig > sig && openssl pkeyutl -verify -rawin -pubin -inkey release-key.pub -in SHA256SUMS -sigfile sig`) and the file (`shasum -a 256 -c SHA256SUMS --ignore-missing` on macOS, `sha256sum -c SHA256SUMS --ignore-missing` on Linux, `Get-FileHash` on Windows), make it executable and put it on your `PATH`.
- From source: `cargo build --release --locked` (Rust through rustup or `brew install rust`); the binary is `target/release/yenadoer`.

## Use
1. `yenadoer pair ws://<yena-host>` (or `wss://…` behind TLS; the path defaults to `/doer`). It prints a pairing code, single use and valid 10 minutes, or as long as `--ttl` says (`30m`, `12h`, `7d`; 1 minute to 7 days). Until the code is used or expires, `pair` shows the same code again, so a restart does not make you paste a new one; `--new` makes a fresh code (the old one stops working, since yena then waits for the new one).
2. In yena, yourself (an assistant is refused): `account add <name> --kind doer`, `account secret <name> code` and paste the code; once, `account grant doer`.
3. The doer prints `Paired. Fingerprint: <six words>`; compare them with `doer status <name>` in yena. Different words: `account remove <name>` in yena, `yenadoer unpair`, pair again.
4. `yenadoer allow ~/src/web` (optionally `--name <n>`, `--net`, `--confirm`). The doer keeps running after pairing; later start it with `yenadoer` (the same as `yenadoer run`; `yenadoer help`, `--help` or `-h` prints the commands).

Commands: `pair <url> [--ttl <time>] [--new]`, `run`, `allow <dir> [--name <n>] [--net] [--confirm]`, `disallow <name>`, `folders`, `status`, `unpair` (forgets the server and makes a new doer key, so the old pairing is useless), `audit [--tail <n>]`, `--version`, `help`.
Exit codes: 0 ok, 1 error, 2 usage, 3 yena refused this doer (removed, or yena's key changed: pair again).
The doer refuses to run as root, and only one doer runs per user: a second `yenadoer` (or `pair`) stops with "already running", since two with the same pairing would push each other off Yena.

## Where it keeps things
- Config (0700): macOS `~/Library/Application Support/yenadoer`, Linux `${XDG_CONFIG_HOME:-~/.config}/yenadoer`, Windows `%APPDATA%\yenadoer`: `key` (the doer's private key, 0600) `config.json` (0600: the server URL and pinned key, a pending pairing, the folders) and `run.lock` (the running doer's pid; it keeps a second doer from starting).
- State: macOS `~/Library/Logs/yenadoer`, Linux `${XDG_STATE_HOME:-~/.local/state}/yenadoer`, Windows `%LOCALAPPDATA%\yenadoer`: `audit.log` (one JSON line per event, metadata only, never contents or output; rotated at 10 MiB, 3 kept).
- Anything else running as you can read the key and config; that is the same trust as your shell.

## What yena can do in an allowed folder
- `allow` refuses `/`, your home folder and the folders above it, system folders, secret folders (`.ssh`, cloud credentials, keychains…), the doer's own folders and any folder that overlaps another allowed one.
- Paths stay inside the folder's real path (no `..`, no symlink out); files with secret names (`.env*` except templates, keys and certificates, `id_*` private keys, `.netrc`, `.npmrc`, `secrets/`, `credentials.json`, `.pypirc`, `.git-credentials`) are never read or written; `.yenarules`, `.git/hooks`, `.git/config`, `.envrc` and `.yena` are never written.
- `.yenarules` files in the folder apply as in yena: `[deny read]`, `[deny write]` refuse; `[ask read]`, `[ask write]` ask you first, in Yena.
- Writing an autorun file (build scripts, `package.json`, `Makefile`, `Dockerfile`, CI and editor folders, shell rc files, `.git/info`…) asks you first, in Yena.

## Commands (bash)
- macOS: Seatbelt (`sandbox-exec`); Linux: bubblewrap (`bwrap`, install it from your distribution); Windows: not supported yet.
- A command writes only in its folder and a private temp folder; it reads the system, the folder and your toolchains (`.cargo/bin`, `.rustup`, `.nvm`, `.pyenv`…), but not the rest of your home, other homes or mounted volumes, and never secret files.
- No network unless the folder was allowed with `--net` (then outbound only).
- `.yenarules` apply inside commands too, `ask` sections as `deny` (a command cannot stop to ask; `doer read` and `doer write` still ask): `[deny read]`/`[ask read]` paths can be neither read nor changed, `[deny write]`/`[ask write]` paths are read only. On macOS every `.yenarules` of the folder becomes a path rule (files that exist and that do not yet, `!` exceptions included); a pattern Seatbelt cannot express exactly, or a folder of more than 500 000 entries, refuses the command. On Linux only the paths found by a walk of at most 20 000 entries are closed; a folder bigger than that asks you before each command.
- A command runs without a question, except in folders with `--net` or `--confirm`, with `--autorun`, and in the Linux case above.
- Autorun files cannot be changed by a command (macOS: denied; Linux: changed ones are put back afterwards and reported) unless Yena asks with `--autorun`, which you confirm in Yena.
- With `--confirm` on the folder, every command asks you first, in Yena.
- Limits: 120 s by default, at most 1800 s; 4 MiB of output; 4 commands at once.
- The doer never asks anything on its own terminal: start it and leave it. Each question goes to Yena, which asks you (in the chat when an assistant runs the command; a command you typed yourself counts as your yes). No answer within 15 minutes is a "no".

## The secret scanner
Every message in both directions is scanned for private keys and well-known token formats; a hit stops that call (`blocked`), and a command whose output hit is killed. It is best effort; the boundary is the sandbox and the path rules.

## Uninstall
`yenadoer unpair`, then delete the config and state folders above and the binary; in yena, `account remove <name>`.

## Development

`cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings` and `cargo test --locked` are what CI runs (Linux, macOS, Windows). A tag `v<version>` (the version in `Cargo.toml`) builds the release: a static program for each system and `SHA256SUMS`, signed with yena's release key (`release/sign.sh`; the secret `YENA_RELEASE_KEY`). yena's `doer binaries fetch <version>` checks the signature and the files. The tag has to be on `main`.

`protocol/` is the contract with yena's `doer` module, which keeps the same three files. `tests/protocol_vectors.rs` generates `protocol/vectors.json` and fails when the file drifts from the code; after a change, copy `protocol/` to the module (`modules/doer/protocol/` in yena) and run its tests (`dev check doer`), which check the same bytes from the TypeScript side.
