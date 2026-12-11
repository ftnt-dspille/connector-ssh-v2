# make ci runs the same commands as .github/workflows/tests.yml.
# Needs the dev deps installed (pip install -r requirements-dev.txt); ruff comes from there, pinned to 0.17.6.
.PHONY: ci hooks

ci:
	ruff check
	ln -sfn ssh-v2 ssh_v2; mypy ssh_v2; s=$$?; rm -f ssh_v2; exit $$s
	! grep -rP '[\x{2013}\x{2014}]' ssh-v2
	pytest -v

# Point git at the tracked .githooks/ directory (pre-push runs make ci).
hooks:
	git config core.hooksPath .githooks
