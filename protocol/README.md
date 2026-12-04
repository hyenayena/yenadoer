# yenadoer protocol v1

The contract between `yenadoer` (the program on the user's machine: this repository, https://github.com/hyenayena/yenadoer) and the `doer` module on the yena server (https://github.com/hyenayena/doer).
This file is normative; `vectors.json` holds byte-exact test vectors that both sides check (`tests/protocol_vectors.rs` of yenadoer generates it, and its normal test fails when the file drifts from the code).
Neither side changes this folder alone.

## Roles
- yena is the hub. A doer connects out to yena and only runs what yena asks, inside folders the person at the machine allowed. Doers never talk to each other, and nothing a doer sends runs anything on yena or reaches another doer.
- Static keys: X25519. yena has one server key (account `doer-server`); each doer has its own key in its config dir.

## Transport
- WebSocket (RFC 6455), default path `/doer`; binary messages only; one WebSocket message is one protocol unit.
- The doer sends no `Origin` header. yena refuses an upgrade with `Origin` (browsers), a text frame (close 1003), fragmented or compressed frames (no extensions are negotiated) and any frame over 65 535 bytes (close 1009).

## Hello (clear, first binary message from the doer, within 5 s)
- Bytes `59 44 4F 31` (`YDO1`), then the mode: `0x01` (pair) followed by the 8-byte pairing id, or `0x02` (connect). Anything else: close 1002.
- Prologue of the Noise handshake: ASCII `yenadoer/1\n` followed by the hello bytes, so the hello is authenticated.

## Handshakes
- Pair: `Noise_XXpsk3_25519_ChaChaPoly_SHA256`, the doer is the initiator, the PSK comes from the pairing code. yena looks the pairing id up among pending codes; an unknown id closes with 4004 (`unknown pairing`) and does not count as a failure (the doer polls every 10 s while it waits). After message 3 yena checks that the doer's static key equals the key in the code.
- Connect: `Noise_IK_25519_ChaChaPoly_SHA256`, the doer is the initiator and knows yena's pinned static key; yena takes the doer's static from message 1 and accepts only the pin of an enabled, paired doer account.
- Handshake payloads are empty; each handshake message is at most 1024 bytes; the whole handshake completes within 10 s of the upgrade. Every failure closes with 4001 and no detail.

## Transport messages
- Every later WebSocket message is one Noise transport message (at most 65 535 bytes, so at most 65 519 bytes of plaintext); the plaintext is one UTF-8 JSON object. A decryption failure closes the connection (nonces are implicit; TCP keeps order).
- Rekey: a side sends `{"t":"rekey"}` as the last message under its current send key, then applies Noise `Rekey()` to its send cipher; the receiver applies `Rekey()` to its receive cipher right after decrypting that message. Each side rekeys its send direction every 4096 messages or 10 minutes, whichever comes first.

## Fingerprint
SHA-256(`"yenadoer fingerprint v1\0"` || yena static public || doer static public), the first 6 bytes, each an index into `words.txt`, joined by spaces.
`words.txt` is the even column of the PGP word list (two-syllable words, `aardvark` … `zulu`), lowercase; source: Wikipedia, "PGP word list".

## Pairing code
- Payload: `0x01` (version) | doer static public (32) | PSK (32) | pairing id (8) | expiry, unix seconds, u32 big-endian (4) | URL length (1) | URL (UTF-8, 1..200 bytes, normalized as below).
- Checksum: the first 4 bytes of SHA-256(`"yenadoer code v1\0"` || payload).
- Code: `YD1-` + Crockford base32 (alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, uppercase, no padding, big-endian bits, the last group zero-padded) of payload || checksum, in groups of 8 joined by `-`.
- Parsing: the prefix `YD1-` (any case), then drop spaces and `-`, uppercase, map `O` to `0` and `I`/`L` to `1`; refuse other characters, non-zero padding bits, a bad checksum, a version other than 1, a malformed length or a URL that does not normalize to itself.
- URL normalization: scheme `ws` or `wss` (lowercase), a host (lowercased with its port), no user info, query, fragment, backslash or whitespace; the path is `/doer` when empty or `/`; at most 200 bytes.
- Expiry: the doer sets now + 600 s by default, or the `pair --ttl` it was given (1 minute to 7 days); yena refuses a code whose expiry has passed (2 minutes of clock skew allowed) or lies more than 7 days and a minute ahead. A code is single use on both sides; until it expires or is used, `pair` shows the same code again.

## Application messages
Unknown keys or `t`, and wrong types, are protocol errors: the receiver closes the session.
- doer -> yena, first, within 5 s of the handshake: `{"t":"hello","doer":"<semver>","proto":1,"platform":"macos|linux|windows","arch":"aarch64|x86_64"}`; yena answers `{"t":"welcome","server":"<module version>"}`.
- yena -> doer: `{"t":"call","id":"<[A-Za-z0-9-]{1,32}>","op":"status|read|write|bash","args":{…}}`, `{"t":"data","id","seq":n,"b64":"…","last":bool}` (write upload), `{"t":"cancel","id"}`, `{"t":"answer","id","yes":bool}` (the user's answer to that call's `ask`; an answer for a call that already ended is dropped), `{"t":"rekey"}`.
- doer -> yena, only for a call id yena opened and that is not finished: `{"t":"event","id","kind":"output","stream":"stdout|stderr","data":"<text>"}`, `{"t":"event","id","kind":"ask","data":"<question, at most 600 characters>"}` (the doer needs a yes: an `ask` rule in `.yenarules`, an autorun file, a folder allowed with `--confirm`, `bash --autorun`; yena asks its user and sends `answer`; the doer never asks on its own terminal and takes no answer within 15 minutes as no), `{"t":"data","id","seq":n,"b64":"…"}` (read download), then exactly one `{"t":"result","id","data":{…}}` or `{"t":"error","id","code","message"}`; plus `{"t":"rekey"}`. Anything else (another id, a `call`, a second `hello`) is a protocol error.

### Ops
- `status {}` -> `{doer, proto, platform, arch, bash:"seatbelt"|"bwrap"|"unavailable", bashReason?, folders:[{name, net, confirm}], limits:{readMax, writeMax, outputMax, timeoutMax}}`.
- `read {folder, path, offset?, length?}` -> data chunks of at most 32 KiB raw, then `{size, mtime, mode, offset, bytes, eof, sha256}`; at most 4 MiB per call.
- `write {folder, path, size, sha256, mode:"create"|"replace"|"any", mkdirs?}` plus data chunks from yena (their sum is `size`, at most 4 MiB; the sha256 is checked before anything is written) -> `{size, created}`.
- `bash {folder, command, timeout?, autorun?}` (command at most 64 KiB, no NUL; timeout 1..1800 s, default 120) -> output events (at most 8 KiB of UTF-8 each, lossy) -> `{exit:int|null, signal:string|null, timedOut, ms, bytes, truncated, autorun?:{changed:[relative paths, at most 20], reverted:bool}}`. A non-zero exit is a result, not an error.
- Error codes: `invalid`, `unknown_op`, `not_found`, `denied` (path rule, rules file, outside the folder), `refused` (the person at the machine said no, did not answer in 120 s, or there is no terminal), `exists`, `too_large`, `busy`, `unavailable` (no sandbox, bash on Windows), `blocked` (secret scanner), `cancelled`, `failed`, `protocol`.

## Limits
8 active calls per session; 4 bash commands at once per doer; read and write 4 MiB per call; bash output 4 MiB (then dropped and `truncated`); a question waits 15 minutes for Yena's answer.

## Secret scanner
Both sides scan every application message in both directions, before encrypting and after decrypting: the JSON text, and the decoded bytes of every `b64` field, with the last 512 bytes carried over per call and stream so a secret split across chunks is still seen.
On a hit the message is not sent (outgoing) or dropped (incoming), the call ends with `blocked` naming the pattern id (never the text), the doer kills a bash command whose output hit, and both sides record a metadata event.
Pattern ids and shapes:
- `pem-private-key`: `-----BEGIN … PRIVATE KEY-----` (PEM, OpenSSH, PGP `… PRIVATE KEY BLOCK`)
- `aws-access-key`: `AKIA`/`ASIA` + 16 uppercase letters or digits
- `github-token`: `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` + 36, or `github_pat_` + 60 or more
- `anthropic-key`: `sk-ant-` + 20 or more of `[A-Za-z0-9_-]`
- `openai-key`: `sk-` or `sk-proj-` + 32 or more of `[A-Za-z0-9_-]`
- `slack-token`: `xox[abposr]-` + 10 or more; `slack-webhook`: `https://hooks.slack.com/services/…`
- `google-api-key`: `AIza` + 35; `stripe-live-key`: `sk_live_`/`rk_live_` + 16 or more; `npm-token`: `npm_` + 36
- `generic-secret`: a name containing `key`, `secret`, `token`, `password`/`passwd` or `auth`, then `=` or `:`, then a value of 20 or more base64 or hex characters whose Shannon entropy is at least 3.5 bits per character
The scanner is best effort; the boundary is the sandbox and the path rules. The vectors store token-like strings in parts, joined by the tests, so no file holds a literal that looks like a live secret.
