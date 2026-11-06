# FILER Linux laboratory (WIP)

On a disposable Ubuntu installation with Python 3, venv and OpenSSL installed:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
python tests/linux_integration/run_lab.py
```

The runner creates two synthetic roots, temporary HMAC keys and a loopback TLS certificate, starts two agents and a dashboard, and cleans up processes and temporary files. It checks listing, download, client isolation, a missing grant, HMAC authentication and replay. These scenarios have not yet been executed on Linux. Revocation, traversal, symlinks, restart, concurrent changes and network failures remain pending. It runs under the invoking account: the roots are not isolated by distinct OS identities. Do not use real data. The manually triggered GitHub Actions workflow has not been executed.
