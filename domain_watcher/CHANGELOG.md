# Changelog

## 0.2.7 — Release candidate 08

- Adds a persistent, deterministic ownership import plan with Core approval binding.
- Adds transactional import readback, typed parity evidence and idempotent recovery.
- Adds a host-gated ownership writer freeze and pre-cutover rollback protocol.
- Adds the Domainer ownership read provider used by the Core compatibility facade after cutover.
- Keeps the technical plugin ID `domain-watcher`, service ID, permissions and Registry type stable; commercial navigation label is “Domainer — Domínios”.
- Requires separate host approval for `core.domain_migration` and `core.domain_ownership_provider`; the manifest does not approve either port.

This candidate is not published or installed in DEV. No import or cutover was performed.
