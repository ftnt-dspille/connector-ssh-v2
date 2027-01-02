# Permissions per operation: SSH v2

The connector speaks SSH/SFTP to the target host named in the configuration
(`host`, `username`, password or private key). There is no vendor API and no
scope to grant: the permission each operation needs is the rights that
configured OS account has on the target host, plus FortiSOAR-side attachment
access for the file operations. The table is derived from the connector's code
(`operations.py`, `client.py`, `config.py`) and is marked *inferred from code* -
an SSH server's permission model is its OS privileges, not a documented API
scope.

| Operation | Calls | Required access (least privileged) | Source |
|---|---|---|---|
| Run Command (`run_command`) | SSH exec channel (`build_command` + arguments) on the target | An SSH login that may start a shell session; only the filesystem/command rights the command needs. With **Use Sudo**: a sudoers entry for those commands (`NOPASSWD`, or the `Sudo Password` field must be set) *inferred from code* | [OpenSSH ssh(1) / sshd(8)](https://man.openbsd.org/sshd) |
| Run Script (`run_script`) | SSH exec channel; the script arrives on stdin to the chosen interpreter (`bash`, `sh`, `python3`, `powershell`) - nothing is written to the target's disk | An SSH login that may execute the chosen interpreter; sudo as for `run_command` (a script on stdin cannot use sudo) *inferred from code* | [OpenSSH ssh(1) / sshd(8)](https://man.openbsd.org/sshd) |
| Upload File (`upload_file`) | Downloads the source attachment from FortiSOAR, then SFTP `put` (+ optional `chmod`) to the remote path | Read on the FortiSOAR attachment (the service identity's Read on Attachments); on the target, an SFTP-enabled login with **write** on the remote directory (and write on the target file when it exists) *inferred from code* | [OpenSSH sftp(1)](https://man.openbsd.org/sftp) |
| Download File (`download_file`) | SFTP `stat` + `get` of the remote file, then uploads it to FortiSOAR as an attachment | Read on the remote file for the SFTP login; on the FortiSOAR side, permission to create attachments for the service identity *inferred from code* | [OpenSSH sftp(1)](https://man.openbsd.org/sftp) |
| List Directory (`list_directory`) | SFTP `listdir_attr` on the given path | An SFTP-enabled login with **read** on the listed directory *inferred from code* | [OpenSSH sftp(1)](https://man.openbsd.org/sftp) |
| Get Host Key (`get_host_key`) | SSH connect, reads the server host key, runs `true` | SSH auth (network reachability + the configured credential) only - no command or filesystem rights beyond running the built-in `true` *inferred from code* | [OpenSSH ssh-keygen(1) fingerprints](https://man.openbsd.org/ssh-keygen) |

## Who grants what

- **On the target host**: create a least-privileged service account. Shell
  logins need only the rights the commands use; prefer restricting the account
  (`ForceCommand`, a restricted shell, or command allow-listing in sudoers)
  over reusing an admin account. Grant sudo only for named commands, and keep
  `Use Sudo` off otherwise.
- **In FortiSOAR**: `upload_file` reads the source attachment and
  `download_file` creates one, so the connector's service identity needs Read
  and Create on Attachments for those operations. See the
  [FortiSOAR Roles documentation](https://docs.fortinet.com/document/fortisoar/8.0.1/administration-guide/467614/roles).
- **In FortiSOAR**: connector actions are RBAC-governed; a Connector
  Administrator can restrict these operations to chosen roles (see the
  [FortiSOAR Connectors Guide](https://docs.fortinet.com/document/fortisoar/8.0.1/connectors-guide)).
- **Host key verification**: pin the fingerprint (`get_host_key` prints it) so
  the connector refuses unexpected host keys rather than trusting new ones.
