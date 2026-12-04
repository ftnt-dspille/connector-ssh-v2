# SSH v2

Run commands and scripts, and move files, on Linux and Unix servers over SSH and SFTP. Built for playbooks that run
on an agent inside your network.

## Contents

- [Configuration](#configuration)
- [Actions](#actions)
- [Passing values from records](#passing-values-from-records)
- [Timeouts](#timeouts)
- [Host key pinning](#host-key-pinning)
- [Running as sudo](#running-as-sudo)
- [Moving from SSH 2.x](#moving-from-ssh-2x)

## Configuration

| Field | Notes |
|---|---|
| Host, Port | The SSH server. Port defaults to 22. |
| Username | The account the connector signs in as. |
| Authentication Type | **Password**, or **Private Key** (Ed25519, ECDSA or RSA, with an optional Key Passphrase). |
| Host Key Policy | **Accept Any Host Key**, or **Pin Host Key Fingerprint** with a `SHA256:...` fingerprint. |
| Connect Timeout (s) | Seconds to connect and sign in. Default 10. |
| Command Timeout (s) | Default limit on how long a command runs. Default 300. Each action can override it. |
| Sudo Password | Sent to sudo on stdin when an action runs as sudo. Leave empty for passwordless sudo. |

The health check signs in and runs `true`.

## Actions

| Action | What it does | Output |
|---|---|---|
| Run Command | Runs Command with Arguments appended, each one quoted. | `exit_code`, `stdout`, `stderr`, `timed_out`, `truncated`, `duration_ms`, `host` |
| Run Script | Sends Script to bash, sh, python3 or PowerShell on stdin. Nothing is written to disk. Arguments reach the script as `$1`, `$2` (or `sys.argv`). | Same as Run Command |
| Upload File | Copies an attachment (IRI or record) to Remote Path over SFTP, with optional octal Mode. A path ending in `/` keeps the file name. | `remote_path`, `bytes` |
| Download File | Copies Remote Path into a new attachment. Refuses files over Max Size (MB), default 100. | `filename`, `bytes`, `attachment` |
| List Directory | Lists Path. | `entries` with `name`, `type`, `size`, `mode`, `modified` |
| Get Host Key | Signs in and returns the server's host key fingerprint. | `host_key_fingerprint` |

Run Command and Run Script fail the step when the exit code is not in Allowed Exit Codes (`0` by default; a list
such as `0,1`; or `*` for any). The error carries the exit code and the end of stderr. Each of stdout and stderr is
kept up to Max Output (KB) (default 1024); past that, `truncated` is true.

## Passing values from records

Put the program and its fixed options in **Command**, and every value that comes from a record in **Arguments**
(one per line, or a JSON list). Each argument is quoted before it reaches the remote shell, so it arrives as one
literal value whatever it contains:

- Command: `grep -c --`
- Arguments: `{{ vars.input.records[0].sourceIp }}` and `/var/log/secure` on two lines

Never build Command from record values. A value such as `host1; id` is a second command to a shell.

## Timeouts

Connect Timeout covers connecting and signing in. Command Timeout covers how long the command may run, and a step
can set its own. A command that runs past it fails with **Command did not finish within N s** and the output so far.

Only connecting is retried (twice, for refused connections and banner timeouts from a busy server). A command that
started is never run again.

## Host key pinning

Run **Get Host Key** once, or run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server. Set Host Key
Policy to **Pin Host Key Fingerprint** and paste the `SHA256:...` value. A different key fails with
**Host key mismatch**.

## Running as sudo

Tick **Run as sudo**. The command runs as `sudo -S -p '' -- sh -c '<command>'`, and Sudo Password, if set, is sent
on stdin. The password is never part of the command line.

## Moving from SSH 2.x

| SSH 2.x | SSH v2 |
|---|---|
| Execute remote command, `cmd` | Run Command, `command` plus `arguments` |
| `allowed_exit` (`-1,0`) | Allowed Exit Codes (`0`) |
| Timeout (connect and read) | Connect Timeout and Command Timeout |
| Output: a string | Output: `stdout` and the fields above |
| Always a PTY (CR LF line ends) | No PTY unless Use PTY is ticked |
| Execute remote python | Run Script with Interpreter `python3` |
