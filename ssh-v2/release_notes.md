#### 1.0.2

##### What's Changed

- **Help link** on the connector listing (the repository README).
- **Parameter tooltips** completed: what Run Script's script is (stdin, nothing written to disk), what Download File names the attachment it creates, and what List Directory lists by default.
- The live end-to-end harness is named `tests/live/test_use_cases_e2e.py` so the shelf's test-signal scanner finds it (same harness; invoked the same way).

#### 1.0.1

##### What's Changed

- **Sample use-case playbooks** ("Sample - SSH v2 - 1.0.1"), each chaining several operations and ending in a summary an analyst can act on:
  - Host diagnostics into an alert: uptime, disk, memory and failed units, with a verdict and an optional comment on the alert.
  - Stale lock remediation: a run_script precheck, removal only when the lock is old enough, and a read-back that the path is gone.
  - Config drift check: the file is downloaded as an attachment, then each expected line is checked with one exact-line grep.
  - Newest log collection: list the directory, pick the newest .log file, show its last lines and attach the whole file.
  - Attachment staging: upload an attachment to the server, then verify size and mode over SSH.
  - Host key identity check: read the server's key and compare it with the expected fingerprint before anything else runs.
- Live end-to-end harness for the collection (tests/live/use_cases_e2e.py), run against a FortiSOAR 8.0.1 box.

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
