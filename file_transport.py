"""Authenticated, read-only dashboard-to-agent transport primitives.

No endpoint, key, or agent mapping is configured by this module. Production
setup must provide a TLS sender and a durable nonce-claim implementation.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time

import requests
from nonce_guard import NonceGuardError
from file_service import (FileAccessContext, FileServiceContractError,
                          StorageMeasureContext)


MAX_MESSAGE_BYTES = 8 * 1024 * 1024
ALLOWED_OPERATIONS = {'list', 'read', 'measure'}
PROTOCOL_VERSION = 2


class TransportError(ValueError):
    pass


class NonceStoreError(RuntimeError):
    pass


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(',', ':')).encode('ascii')


def _mac(key, envelope):
    unsigned = {k: v for k, v in envelope.items() if k != 'mac'}
    return hmac.new(key, _canonical(unsigned), hashlib.sha256).hexdigest()


def sign_message(key, kind, nonce, payload, timestamp=None):
    if not isinstance(key, bytes) or len(key) < 32:
        raise TransportError('invalid transport key')
    if kind not in ('request', 'response') or not isinstance(nonce, str) or len(nonce) > 128:
        raise TransportError('invalid message')
    envelope = {'version': PROTOCOL_VERSION, 'kind': kind, 'nonce': nonce,
                'timestamp': int(time.time() if timestamp is None else timestamp),
                'payload': payload}
    if len(_canonical(envelope)) > MAX_MESSAGE_BYTES:
        raise TransportError('message too large')
    envelope['mac'] = _mac(key, envelope)
    return envelope


def verify_message(key, envelope, kind, expected_nonce=None, now=None, window=30):
    if not isinstance(key, bytes) or len(key) < 32:
        raise TransportError('invalid transport key')
    if not isinstance(envelope, dict) or set(envelope) != {
            'version', 'kind', 'nonce', 'timestamp', 'payload', 'mac'}:
        raise TransportError('invalid envelope')
    if (envelope['version'] != PROTOCOL_VERSION or envelope['kind'] != kind or
            not isinstance(envelope['nonce'], str) or not envelope['nonce'] or
            (expected_nonce is not None and not hmac.compare_digest(envelope['nonce'], expected_nonce))):
        raise TransportError('message binding failed')
    if not isinstance(envelope['timestamp'], int):
        raise TransportError('invalid timestamp')
    current = int(time.time() if now is None else now)
    if abs(current - envelope['timestamp']) > window:
        raise TransportError('expired message')
    if len(_canonical(envelope)) > MAX_MESSAGE_BYTES:
        raise TransportError('message too large')
    expected = _mac(key, envelope)
    if not isinstance(envelope['mac'], str) or not hmac.compare_digest(expected, envelope['mac']):
        raise TransportError('authentication failed')
    return envelope['payload']


class SignedHTTPTransport:
    """POST signed JSON to a fixed, verified HTTPS agent endpoint."""
    def __init__(self, endpoint, key, timeout=5, session=None, ca_bundle=None):
        from urllib.parse import urlsplit
        parsed = urlsplit(endpoint)
        if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or
                parsed.password or parsed.query or parsed.fragment):
            raise TransportError('agent endpoint must be a fixed HTTPS URL')
        if not isinstance(key, bytes) or len(key) < 32:
            raise TransportError('invalid transport key')
        if timeout <= 0 or timeout > 15:
            raise TransportError('invalid timeout')
        self.endpoint = endpoint
        self.key = key
        self.timeout = timeout
        self.session = session or requests.Session()
        if ca_bundle is not None and (not isinstance(ca_bundle, (str, os.PathLike)) or not os.fspath(ca_bundle)):
            raise TransportError('invalid CA bundle')
        self.verify = os.fspath(ca_bundle) if ca_bundle is not None else True
        if hasattr(self.session, 'trust_env'):
            self.session.trust_env = False

    def __call__(self, hosting_id, actor, operation, path='', *, authorization_context=None, **args):
        if operation not in ALLOWED_OPERATIONS:
            raise TransportError('operation unavailable')
        try:
            if operation == 'measure':
                context = StorageMeasureContext.from_claim(
                    hosting_id, actor, authorization_context)
            else:
                context = FileAccessContext.from_claim(
                    hosting_id, actor, authorization_context)
        except FileServiceContractError as exc:
            raise TransportError('Core authorization context required') from exc
        payload = {'hosting_id': hosting_id, 'actor': actor, 'operation': operation,
                   'path': path, 'args': args,
                   'authorization_context': context.to_claim()}
        nonce = secrets.token_urlsafe(24)
        request = sign_message(self.key, 'request', nonce, payload)
        try:
            response = self.session.post(self.endpoint, json=request,
                                         timeout=self.timeout, verify=self.verify,
                                         allow_redirects=False, stream=True)
            if response.status_code != 200:
                raise TransportError('agent unavailable')
            chunks, total = [], 0
            for chunk in response.iter_content(chunk_size=65536):
                total += len(chunk)
                if total > MAX_MESSAGE_BYTES:
                    raise TransportError('agent response too large')
                chunks.append(chunk)
            reply = json.loads(b''.join(chunks).decode('utf-8'))
        except (requests.RequestException, ValueError) as exc:
            raise TransportError('agent unavailable') from exc
        result = verify_message(self.key, reply, 'response', expected_nonce=nonce)
        if not isinstance(result, dict) or set(result) != {'ok', 'result'}:
            raise TransportError('invalid agent response')
        if result['ok'] is not True:
            raise TransportError('agent operation failed')
        return result['result']


class ReadOnlyAgentProtocol:
    """Synthetic or deployed agent endpoint wrapper around a reviewed reader."""
    def __init__(self, key, hosting_id, reader, nonce_guard):
        if not isinstance(key, bytes) or len(key) < 32:
            raise TransportError('invalid transport key')
        if not isinstance(hosting_id, str) or not re.fullmatch(r'[0-9a-f]{32}', hosting_id):
            raise TransportError('invalid configured hosting identity')
        self.key, self.hosting_id, self.reader = key, hosting_id, reader
        self.nonce_guard = nonce_guard

    def handle(self, envelope):
        payload = verify_message(self.key, envelope, 'request')
        nonce = envelope['nonce']
        try:
            accepted = self.nonce_guard.claim(self.hosting_id, nonce, envelope['timestamp'])
        except (NonceGuardError, AttributeError) as exc:
            raise NonceStoreError('nonce store unavailable') from exc
        except Exception as exc:
            raise NonceStoreError('nonce store unavailable') from exc
        if not accepted:
            raise TransportError('replayed request')
        if (not isinstance(payload, dict) or set(payload) !=
                {'hosting_id', 'actor', 'operation', 'path', 'args', 'authorization_context'} or
                payload['hosting_id'] != self.hosting_id or
                not isinstance(payload['actor'], str) or len(payload['actor']) > 128 or
                payload['operation'] not in ALLOWED_OPERATIONS or
                not isinstance(payload['path'], str) or not isinstance(payload['args'], dict)):
            raise TransportError('invalid agent request')
        allowed_args = {'query'} if payload['operation'] == 'list' else set()
        if payload['operation'] == 'measure' and payload['path'] != '':
            raise TransportError('invalid agent measurement request')
        if set(payload['args']) - allowed_args:
            raise TransportError('invalid agent arguments')
        if 'query' in payload['args']:
            query = payload['args']['query']
            if (not isinstance(query, str) or len(query) > 100 or
                    any(ord(char) < 32 for char in query)):
                raise TransportError('invalid agent query')
        try:
            if payload['operation'] == 'measure':
                core_context = StorageMeasureContext.from_claim(
                    self.hosting_id, payload['actor'], payload['authorization_context'])
            else:
                core_context = FileAccessContext.from_claim(
                    self.hosting_id, payload['actor'], payload['authorization_context'])
        except FileServiceContractError as exc:
            raise TransportError('invalid Core authorization context') from exc
        try:
            # The hosting identity is pinned in local agent configuration.
            # The actor is an assertion signed by the trusted dashboard; HMAC
            # authenticates that service, not the end user independently.
            audit_context = {
                'correlation_id': hashlib.sha256(nonce.encode('utf-8')).hexdigest(),
                'actor_source': 'hmac_authenticated_dashboard_assertion',
                'authorization_context': core_context.to_claim(),
            }
            result = self.reader.execute(payload['actor'], payload['operation'],
                                         payload['path'], audit_context=audit_context,
                                         **payload['args'])
            response = {'ok': True, 'result': result}
        except Exception:
            response = {'ok': False, 'result': None}
        return sign_message(self.key, 'response', nonce, response)


class ReadOnlyAgentWSGI:
    """Small POST-only WSGI endpoint; TLS termination is supplied by deployment."""
    def __init__(self, protocol, max_concurrent=4):
        if not isinstance(max_concurrent, int) or isinstance(max_concurrent, bool) or not 1 <= max_concurrent <= 32:
            raise TransportError('invalid concurrency limit')
        self.protocol = protocol
        self.capacity = threading.BoundedSemaphore(max_concurrent)

    def __call__(self, environ, start_response):
        if environ.get('PATH_INFO') != '/v1/files':
            return self._reply(start_response, '404 Not Found', b'not found')
        if environ.get('REQUEST_METHOD') != 'POST':
            return self._reply(start_response, '405 Method Not Allowed', b'method not allowed',
                               [('Allow', 'POST')])
        if environ.get('CONTENT_TYPE', '').split(';', 1)[0].strip().lower() != 'application/json':
            return self._reply(start_response, '415 Unsupported Media Type', b'unsupported media type')
        if not self.capacity.acquire(blocking=False):
            return self._reply(start_response, '503 Service Unavailable', b'agent busy')
        try:
            length = int(environ.get('CONTENT_LENGTH') or '-1')
            if length < 0 or length > MAX_MESSAGE_BYTES:
                raise ValueError('invalid body length')
            raw = environ['wsgi.input'].read(length)
            if len(raw) != length:
                raise ValueError('short body')
            envelope = json.loads(raw.decode('utf-8'))
            result = self.protocol.handle(envelope)
            body = _canonical(result)
            return self._reply(start_response, '200 OK', body,
                               [('Content-Type', 'application/json; charset=utf-8')])
        except NonceStoreError:
            return self._reply(start_response, '503 Service Unavailable', b'agent unavailable')
        except TransportError:
            return self._reply(start_response, '403 Forbidden', b'request denied')
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
            return self._reply(start_response, '400 Bad Request', b'invalid request')
        except Exception:
            return self._reply(start_response, '403 Forbidden', b'request denied')
        finally:
            self.capacity.release()

    @staticmethod
    def _reply(start_response, status, body, headers=None):
        response_headers = [('Content-Length', str(len(body))),
                            ('Cache-Control', 'no-store'),
                            ('X-Content-Type-Options', 'nosniff')]
        response_headers.extend(headers or [('Content-Type', 'text/plain; charset=utf-8')])
        start_response(status, response_headers)
        return [body]
