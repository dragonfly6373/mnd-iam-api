# Reference Snapshot: mnd-store-api IAM Documents

- **Copied:** 2026-11-20 from `mnd-store-api` commit `6d16d42` (`.rules/`), at the user's request.
- **Status:** read-only evidence of the source system (CONTEXT §2, level 3). These files are **not** this repository's ADRs or specifications, and their ADR numbers belong to `mnd-store-api`. Cite them as "store-api ADR-028" and so on. Do not edit them; refresh by copying again and recording the new commit here.
- **Links:** the folder keeps the source layout (`docs/`, `adr/`, `plans/`), so links between copied files resolve. 24 link targets point to files that were not copied (migrations, other ADRs, tasks, plans); read those in `../mnd-store-api` through a task's named paths.

| File | Content |
| --- | --- |
| [docs/02-1_SAD_IAM_Management.md](docs/02-1_SAD_IAM_Management.md) | IAM domain architecture: entities, contracts, permission catalogs, route matrix (§13), logging and audit |
| [docs/IAM_PHONE_OTP_PROCESSING_SUMMARY.md](docs/IAM_PHONE_OTP_PROCESSING_SUMMARY.md) | How the phone-OTP proposal became ADRs and tasks |
| [adr/002-E02-IAM-Module-Architecture.md](adr/002-E02-IAM-Module-Architecture.md) | Original IAM module architecture |
| [adr/025-multi-tenant-architecture-unified-identity.md](adr/025-multi-tenant-architecture-unified-identity.md) | Multi-tenant unified identity |
| [adr/026-phone-number-authentication-otp.md](adr/026-phone-number-authentication-otp.md) | Phone-number authentication with OTP (amended by ADR-029) |
| [adr/028-store-scoped-rbac.md](adr/028-store-scoped-rbac.md) | Store-scoped roles and permission codes, `requirePermission` |
| [adr/029-zalo-otp-verification-step-up.md](adr/029-zalo-otp-verification-step-up.md) | Zalo OTP verification and step-up proofs |
| [adr/036-platform-scoped-roles.md](adr/036-platform-scoped-roles.md) | Platform roles and codes, MFA requirement, template sync |
| [adr/038-admin-client-staff-api-access.md](adr/038-admin-client-staff-api-access.md) | Staff API access, permission catalog (D4), secret keys (D8) |
| [adr/039-invitee-identity-provisioning.md](adr/039-invitee-identity-provisioning.md) | Invitee identity provisioning |
| [plans/international-otp-delivery-plan.md](plans/international-otp-delivery-plan.md) | International OTP delivery plan |
