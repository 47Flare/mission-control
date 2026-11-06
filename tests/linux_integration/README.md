# FILER Linux laboratory (WIP)

On a disposable Ubuntu installation with Python 3, venv and OpenSSL installed:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
python tests/linux_integration/run_lab.py
```

The runner creates two synthetic roots, temporary HMAC keys and a loopback TLS certificate, starts two agents and a dashboard, and cleans up processes and temporary files. It checks listing, download, client isolation, a missing grant, HMAC authentication and replay. These scenarios have not yet been executed on Linux. Revocation, traversal, symlinks, restart, concurrent changes and network failures remain pending. It runs under the invoking account: the roots are not isolated by distinct OS identities. Do not use real data. The manually triggered GitHub Actions workflow has not been executed.

Concurrency and communication regression: the Linux runner pauses the real engine after its first read, tests mutation and atomic replacement, and runs parallel readers with a separate writer. It also injects truncated, unauthenticated and delayed replies in the synthetic agent and terminates the agent while a response is held. The approved SHA-256 manifest rejects bytes that differ from the reviewed digest; it does not provide a filesystem snapshot or prove that no intermediate change occurred. The locking used by the agent does not coordinate external writers. These results do not validate dynamic reading or writes.
