# Maily 1.8.2 domain association

This patch adds bounded, sanitized failure-stage logging to the existing
Superadmin domain-association operation and prevents concurrent updates from
silently moving an active domain between accounts. It uses the existing Core
Resource Registry, account-service validation, plugin storage, and audit path.

Logs include only a generated/request correlation ID, one fixed operation stage,
exception class, and a bounded reason code. They never include domain names,
account or service identifiers, credentials, or provider response bodies.

The customer inventory remains filtered by the selected account's active
Maily service and explicitly associated domain list. Different domains can be
associated with different active accounts; an already active domain cannot be
reassigned by the association endpoint.
