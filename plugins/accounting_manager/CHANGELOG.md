# 0.1.2 review-candidate update

- Resolve financial ledgers through host Resource Registry discovery and bind authorization/finalizer to the opaque active resource ID.
- Fail closed for missing, revoked, ambiguous or service-mismatched resources; normal requests never create or revive registry rows.
- Require the trusted host composition to approve `resource_read_types=("financial-ledger",)` explicitly.
- Add actual Core Registry ownership, revoked-resource non-recreation and `platform-billing` worker service-revalidation coverage.
- No new financial features; approval and installation remain host-owned.
