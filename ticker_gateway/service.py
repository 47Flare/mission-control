"""Transport-neutral Email Gateway orchestration; deliberately not Flask-wired."""
import hashlib
from dataclasses import replace

from .models import IngestResult, SubmissionResult
from .parsing import MAX_RAW_BYTES, MalformedEmail, parse_email


class _EnqueueFailure(Exception):
    def __init__(self, kind):
        self.kind = kind


class EmailGateway:
    def __init__(self, *, store=None, core=None, support=None, mail_service=None,
                 automatic_processing=False, automatic_delivery=False, enabled=False):
        self.store = store
        self.core = core
        self.support = support
        self.mail_service = mail_service
        self.automatic_processing = bool(automatic_processing)
        self.automatic_delivery = bool(automatic_delivery)
        self.enabled = bool(enabled)

    def ingest(self, envelope):
        source_key = envelope.origin.source_key
        if not self.enabled:
            return IngestResult('disabled', source_key, reason='ticker_disabled')
        if self.store is None:
            return IngestResult('unavailable', source_key, reason='store_unavailable')
        bounded_raw = envelope.raw[:MAX_RAW_BYTES] if isinstance(envelope.raw, bytes) else b''
        raw_digest = hashlib.sha256(bounded_raw + str(len(envelope.raw) if isinstance(envelope.raw, bytes) else 0).encode()).hexdigest()
        try:
            parsed = parse_email(envelope.raw)
        except MalformedEmail as exc:
            with self.store.transaction() as uow:
                if not uow.reserve_inbound(source_key, None):
                    return IngestResult('duplicate', source_key)
                uow.place_in_triage(source_key, None, str(exc), raw_digest)
                uow.finish_inbound(source_key, 'triage', None)
                uow.audit('inbound_malformed_triage', source_key, str(exc))
            return IngestResult('triage', source_key, reason=str(exc))

        with self.store.transaction() as uow:
            if not uow.reserve_inbound(source_key, parsed.message_id):
                return IngestResult('duplicate', source_key)
            if not self.automatic_processing:
                return self._triage(uow, source_key, parsed, raw_digest, 'automatic_processing_disabled')
            if parsed.auto_submitted:
                return self._triage(uow, source_key, parsed, raw_digest, 'automatic_message')
            if self.core is None:
                return self._triage(uow, source_key, parsed, raw_digest, 'core_unavailable')
            if self.support is None:
                return self._triage(uow, source_key, parsed, raw_digest, 'support_unavailable')
            identity = self.core.authenticate_inbound(parsed, envelope, uow)
            if identity is None:
                return self._triage(uow, source_key, parsed, raw_digest, 'identity_unverified')
            matches = tuple(self.support.find_ticket_matches(parsed, uow))
            if len(matches) > 1:
                return self._triage(uow, source_key, parsed, raw_digest, 'ambiguous_thread')
            if matches:
                match = matches[0]
                # A public number is only a lookup hint; never an authorization proof.
                if (match.method != 'message_thread' or match.owner_account_id != identity.account_id or
                        not self.core.may_reply_to_ticket(identity, match.ticket_id, match.owner_account_id, uow)):
                    return self._triage(uow, source_key, parsed, raw_digest, 'ticket_not_authorized')
                self.support.append_inbound_message(match.ticket_id, identity, parsed, envelope, uow)
                uow.finish_inbound(source_key, 'associated', match.ticket_id)
                return IngestResult('associated', source_key, match.ticket_id)
            if not self.core.may_open_ticket(identity, uow):
                return self._triage(uow, source_key, parsed, raw_digest, 'contact_not_authorized_to_open')
            ticket_id, public_number = self.support.create_ticket_from_email(identity, parsed, uow)
            self.support.append_inbound_message(ticket_id, identity, parsed, envelope, uow)
            uow.finish_inbound(source_key, 'created', ticket_id)
            return IngestResult('created', source_key, ticket_id, public_number)

    @staticmethod
    def _triage(uow, source_key, parsed, raw_digest, reason):
        uow.place_in_triage(source_key, parsed, reason, raw_digest)
        uow.finish_inbound(source_key, 'triage', None)
        uow.audit('inbound_triage', source_key, reason)
        return IngestResult('triage', source_key, reason=reason)

    def prepare_public_reply(self, message_id):
        """Queue a committed Support reply separately; enqueue failure cannot erase it."""
        if not self.enabled:
            return 'disabled'
        if self.store is None or self.core is None or self.support is None:
            return 'unavailable'
        try:
            with self.store.transaction() as uow:
                message = self.support.public_reply_for_delivery(message_id, uow)
                if message is None or message.author_kind != 'superadmin':
                    uow.audit('outbound_blocked_non_public', message_id, 'message_not_public_superadmin_reply')
                    return 'not_sendable'
                if not self.core.may_send_to_recipient(message.ticket_id, message.account_id,
                                                       message.recipient, message.author_kind, uow):
                    uow.audit('outbound_blocked_recipient', message_id, 'authorization_revoked_or_invalid')
                    return 'recipient_revoked'
                try:
                    queued = uow.enqueue_public_reply(message, message.idempotency_key)
                except Exception as exc:
                    raise _EnqueueFailure(type(exc).__name__) from None
                if not queued:
                    return 'duplicate'
                uow.audit('outbound_enqueued', message.idempotency_key, message_id)
                return 'pending'
        except _EnqueueFailure as exc:
            # Support committed the reply separately; preserve it and record only a safe error class.
            with self.store.transaction() as uow:
                uow.audit('outbound_enqueue_failed', message_id, exc.kind)
            return 'enqueue_failed'

    def dispatch_one(self, outbox_id):
        """Reserve once; no retry after unknown/uncertain submission results."""
        if not self.enabled:
            return 'disabled'
        if not self.automatic_delivery or self.mail_service is None:
            return 'disabled' if not self.automatic_delivery else 'unavailable'
        if self.store is None or self.core is None:
            return 'unavailable'
        with self.store.transaction() as uow:
            candidates = [item for item in self.store.pending_outbound(uow) if item.outbox_id == outbox_id]
            if len(candidates) != 1:
                return 'not_sendable'
            message = candidates[0]
            if message.author_kind != 'superadmin':
                uow.audit('outbound_blocked_internal', outbox_id, 'non_public_author')
                return 'not_sendable'
            if not self.core.may_send_to_recipient(message.ticket_id, message.account_id,
                                                   message.recipient, message.author_kind, uow):
                uow.audit('outbound_blocked_recipient', outbox_id, 'authorization_revoked_or_invalid')
                return 'recipient_revoked'
            sender_identity = self.mail_service.sender_identity_for(message.account_id, 'support_reply', uow)
            if not sender_identity:
                uow.audit('outbound_blocked_sender', outbox_id, 'no_maily_sender_identity')
                return 'sender_identity_unavailable'
            message = replace(message, sender_identity=sender_identity)
            attempt_id = uow.reserve_outbound(outbox_id, message.idempotency_key)
            if not attempt_id:
                return 'already_attempted'
            # Recheck after reservation at the last possible point before the
            # irreversible SMTP call. A revocation racing the reservation must
            # never deliver to a recipient that is no longer authorized.
            if not self.core.may_send_to_recipient(message.ticket_id, message.account_id,
                                                   message.recipient, message.author_kind, uow):
                uow.finish_outbound(outbox_id, attempt_id, 'failed',
                                    'recipient_revoked_before_transport')
                uow.audit('outbound_blocked_recipient', outbox_id,
                          'recipient_revoked_before_transport')
                return 'recipient_revoked'
        try:
            submitted = self.mail_service.submit(message, attempt_id)
        except Exception:
            submitted = SubmissionResult.UNKNOWN.value
        if submitted == SubmissionResult.ACCEPTED.value:
            state = 'sent'
        elif submitted == SubmissionResult.REJECTED.value:
            state = 'failed'
        else:
            state = 'uncertain'
        with self.store.transaction() as uow:
            uow.finish_outbound(outbox_id, attempt_id, state,
                                None if state == 'sent' else ('submission_rejected' if state == 'failed'
                                                               else 'submission_result_unknown'))
            uow.audit(f'outbound_{state}', outbox_id,
                      'smtp_accepted_not_delivery_confirmed' if state == 'sent' else
                      'do_not_retry_automatically' if state == 'uncertain' else 'submission_rejected')
        return state

    def reconcile_uncertain(self, administrator, attempt_id, decision, evidence):
        """Audit a human decision; reconciliation never submits or retries a message."""
        if not self.enabled:
            return 'disabled'
        if self.store is None or self.core is None:
            return 'unavailable'
        if decision not in ('accepted', 'rejected', 'unknown') or not evidence.strip() or len(evidence) > 500:
            raise ValueError('invalid reconciliation decision')
        authorized = False
        with self.store.transaction() as uow:
            authorized = self.core.may_reconcile_delivery(administrator, attempt_id, uow)
            if not authorized:
                uow.audit('reconciliation_denied', attempt_id, 'authorization_denied')
            else:
                uow.reconcile_uncertain(attempt_id, decision, evidence.strip(), administrator)
                uow.audit(f'reconciled_{decision}', attempt_id, 'operator decision; no resubmission')
        if not authorized:
            raise PermissionError('Core authorization denied reconciliation')
        return decision
