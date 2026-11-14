"""Pinned-host-key SSH local forwarding for the MariaDB adapter.

This module is transport-only: callers supply a trusted server configuration;
no Flask/request data or remote command execution is accepted here.
"""
from __future__ import annotations

import base64
from contextlib import suppress
from dataclasses import dataclass, field
import hashlib
import hmac
import io
import re
import select
import socket
import threading

from .errors import MariaDBError


@dataclass(frozen=True)
class SSHForwardConfig:
    host: str
    port: int
    username: str
    host_key_fingerprint: str
    private_key: str = field(repr=False, compare=False)
    passphrase: str | None = field(default=None, repr=False, compare=False)
    connect_timeout: int = 5
    channel_timeout: int = 5
    max_channels: int = 4

    def __post_init__(self):
        if (not isinstance(self.host, str) or not self.host or len(self.host) > 253
                or any(c in self.host for c in " /\\\x00\r\n")):
            raise ValueError("ssh_host_invalid")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("ssh_port_invalid")
        if (not isinstance(self.username, str) or not re.fullmatch(
                r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", self.username)):
            raise ValueError("ssh_username_invalid")
        if not isinstance(self.host_key_fingerprint, str) or not re.fullmatch(
                r"SHA256:[A-Za-z0-9+/]{43}", self.host_key_fingerprint):
            raise ValueError("ssh_host_fingerprint_invalid")
        if not isinstance(self.private_key, str) or not self.private_key.strip():
            raise ValueError("ssh_private_key_required")
        for value in (self.connect_timeout, self.channel_timeout):
            if type(value) is not int or not 1 <= value <= 60:
                raise ValueError("ssh_timeout_invalid")
        if type(self.max_channels) is not int or not 1 <= self.max_channels <= 32:
            raise ValueError("ssh_concurrency_invalid")


def _fingerprint(key) -> str:
    digest = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode("ascii").rstrip("=")
    return "SHA256:" + digest


def _load_private_key(paramiko, private_key: str, passphrase: str | None):
    for key_type in (paramiko.Ed25519Key, paramiko.RSAKey):
        try:
            return key_type.from_private_key(io.StringIO(private_key), password=passphrase)
        except Exception:
            continue
    raise MariaDBError("ssh_private_key_invalid") from None


class _Forward:
    def __init__(self, config, target_host, target_port):
        self.config = config
        self.target = (target_host, target_port)
        self._stop = threading.Event()
        self._channels = threading.BoundedSemaphore(config.ssh.max_channels)
        self._workers = set()
        self._workers_lock = threading.Lock()
        self._transport = None
        self._listener = None
        self._accept_thread = None

    def start(self):
        try:
            import paramiko
        except ImportError as exc:
            raise MariaDBError("ssh_transport_unavailable") from exc
        sock = None
        try:
            sock = socket.create_connection(
                (self.config.ssh.host, self.config.ssh.port),
                timeout=self.config.ssh.connect_timeout)
            sock.settimeout(self.config.ssh.connect_timeout)
            transport = paramiko.Transport(sock)
            self._transport = transport
            transport.banner_timeout = self.config.ssh.connect_timeout
            transport.auth_timeout = self.config.ssh.connect_timeout
            transport.set_keepalive(15)
            transport.start_client(timeout=self.config.ssh.connect_timeout)
            remote_key = transport.get_remote_server_key()
            actual = _fingerprint(remote_key)
            if not hmac.compare_digest(actual, self.config.ssh.host_key_fingerprint):
                transport.close()
                raise MariaDBError("ssh_host_key_untrusted")
            private_key = _load_private_key(paramiko, self.config.ssh.private_key,
                                            self.config.ssh.passphrase)
            transport.auth_publickey(self.config.ssh.username, private_key)
            if not transport.is_authenticated():
                transport.close()
                raise MariaDBError("ssh_authentication_failed")
            transport.sock.settimeout(None)
            self._transport = transport
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
            listener.bind(("127.0.0.1", 0))
            listener.listen(self.config.ssh.max_channels)
            listener.settimeout(0.25)
            self._listener = listener
            self._accept_thread = threading.Thread(target=self._accept, daemon=True,
                                                   name="sql-manager-ssh-forward")
            self._accept_thread.start()
            return listener.getsockname()[1]
        except MariaDBError:
            if self._transport:
                with suppress(Exception): self._transport.close()
            elif sock:
                with suppress(Exception): sock.close()
            raise
        except paramiko.AuthenticationException:
            if self._transport:
                self._transport.close()
            elif sock:
                with suppress(Exception): sock.close()
            raise MariaDBError("ssh_authentication_failed") from None
        except Exception as exc:
            if self._transport:
                self._transport.close()
            elif sock:
                with suppress(Exception): sock.close()
            raise MariaDBError("ssh_connection_failed") from None

    def _accept(self):
        while not self._stop.is_set():
            try:
                client, address = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._channels.acquire(blocking=False):
                client.close()
                continue
            worker = threading.Thread(target=self._handle, args=(client, address),
                                      daemon=True, name="sql-manager-ssh-channel")
            with self._workers_lock:
                self._workers.add(worker)
            worker.start()

    def _handle(self, client, address):
        channel = None
        try:
            channel = self._transport.open_channel(
                "direct-tcpip", self.target, address,
                timeout=self.config.ssh.channel_timeout)
            if channel is None:
                return
            channel.settimeout(None)
            client.settimeout(None)
            pairs = {client: channel, channel: client}
            while not self._stop.is_set():
                readable, _, _ = select.select((client, channel), (), (), 0.5)
                for source in readable:
                    chunk = source.recv(65536)
                    if not chunk:
                        return
                    pairs[source].sendall(chunk)
        except Exception:
            pass
        finally:
            if channel:
                with suppress(Exception): channel.close()
            with suppress(Exception): client.close()
            self._channels.release()
            with self._workers_lock:
                self._workers.discard(threading.current_thread())

    def close(self):
        self._stop.set()
        if self._listener:
            with suppress(Exception): self._listener.close()
        if self._transport:
            self._transport.close()
        if self._accept_thread:
            self._accept_thread.join(timeout=1)
        with self._workers_lock:
            workers = tuple(self._workers)
        for worker in workers:
            worker.join(timeout=1)


class _ManagedConnection:
    def __init__(self, connection, forward):
        self._connection = connection
        self._forward = forward

    def __getattr__(self, name):
        return getattr(self._connection, name)

    def close(self):
        try:
            self._connection.close()
        finally:
            self._forward.close()


class SSHForwardingMariaDBTransport:
    """Open MariaDB over a loopback-only SSH forward with SQL TLS preserved."""

    def open(self, config):
        try:
            import pymysql
        except ImportError as exc:
            raise MariaDBError("mariadb_driver_unavailable") from exc
        if config.ssh is None:
            raise MariaDBError("ssh_configuration_required")
        forward = _Forward(config, config.host, config.port)
        try:
            local_port = forward.start()
            sock = socket.create_connection(("127.0.0.1", local_port),
                                            timeout=config.connect_timeout)
            connection = pymysql.connections.Connection(
                host=config.host, port=config.port, user=config.username,
                password=config.password, connect_timeout=config.connect_timeout,
                read_timeout=config.read_timeout, write_timeout=config.write_timeout,
                autocommit=True, charset="utf8mb4", ssl_ca=config.ca_file,
                ssl_verify_cert=True, ssl_verify_identity=True, defer_connect=True)
            connection.connect(sock=sock)
            return _ManagedConnection(connection, forward)
        except MariaDBError:
            forward.close()
            raise
        except Exception as exc:
            forward.close()
            number = exc.args[0] if exc.args and type(exc.args[0]) is int else None
            code = {1045: "sql_authentication_failed", 1698: "sql_authentication_failed",
                    2026: "sql_tls_verification_failed"}.get(
                        number, "ssh_sql_connection_failed")
            raise MariaDBError(code) from None
