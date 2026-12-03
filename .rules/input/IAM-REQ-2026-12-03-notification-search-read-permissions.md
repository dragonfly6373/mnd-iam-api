# IAM-REQ: Two read-only platform permission codes (parity with mnd-store-api)

- **Type:** Catalog parity
- **Requested by:** mnd-store-api (run 28)
- **Date:** 2026-12-03
- **Priority:** Normal
- **Related store ADR:** ADR-086 (PROPOSED; the code names are ASSUMPTIONS needing user confirmation)

## Requested change
Add to the IAM platform permission catalog and to the `platform-admin` template, exactly as was done for `platform.workflows.operate`:
- `platform.notifications.read`: read the staff notification delivery log (`GET /system/notifications`, `/system/notifications/providers`).
- `platform.search.read`: read the search index status (`GET /system/search-indexes`).
Both are read-only and, like every platform code, effective only with an enabled MFA factor. They must appear in the `platform_permissions` token claim for a holder, so the store's resource-server path (E20-T01) accepts them.

## Why
The store defines both in `PlatformPermission` and grants them to `platform-admin` by its startup template sync. Until IAM carries them, an IAM-minted token cannot hold them.

## Open questions
If the user renames the codes, the store changes the enum and tells IAM in a new note.
