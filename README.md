# SSH v2 connector for FortiSOAR

The connector documentation ships inside the package: [`ssh-v2/README.md`](ssh-v2/README.md).

## Tests

```bash
uv venv -p 3.9 .venv && uv pip install -p .venv/bin/python -r requirements-dev.txt
.venv/bin/pytest -q
```

The tests start a real SSH and SFTP server in-process (paramiko server side, commands run with `/bin/sh`), so every
action runs against real SSH.
