#### 1.0.0

##### What's Changed

- First release of SSH v2, a rewrite of the SSH connector for playbooks that run on agents.
- **Arguments are quoted.** Run Command and Run Script take an Arguments list; each value is shell-quoted, so a
  record value with spaces, quotes, `;`, `$` or backticks stays one literal argument. With SSH 2.1.3 a value of
  `host1; id` ran `id` on the target.
- **Separate Connect Timeout and Command Timeout** (default 10 s and 300 s, per-step override). With 2.1.3 any
  command quiet for more than 10 s failed with an empty error.
- **Clear errors:** timeouts say how long and show the output so far; a failed exit code shows the code and stderr.
- **Allowed Exit Codes** (`0` by default, a list, or `*`), and the step output carries `exit_code`, `stdout`,
  `stderr`, `timed_out`, `truncated` and `duration_ms`.
- **No PTY by default**, so output keeps its own line endings. Use PTY is a per-step option.
- **Sudo over stdin:** the sudo password never appears on the command line.
- **Host key pinning** (SHA256 fingerprint) and a Get Host Key action to read it.
- **Private keys:** Ed25519, ECDSA and RSA, with an optional passphrase.
- **SFTP:** Upload File (attachment to server), Download File (server to attachment, size cap) and List Directory.
- Connect-phase retries for refused connections and banner timeouts from a busy server; a command that started is
  never run twice.
- No pydantic dependency, so it installs on the agent runtime as is.
