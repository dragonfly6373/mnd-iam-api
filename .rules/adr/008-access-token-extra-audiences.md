# ADR-008: Extra audiences on person access tokens

- **Status:** approved by user decision 2026-12-03 (Q11 = (a)), file `/contracts/iam-requests/IAM-DECISION-2026-12-03-q11-audience.md`.
- **Date:** 2026-12-03

## Context
The `aud` of an access token is the library default: the `client_id` of the issuing client. store-api's resource-server path checks one audience (`STORE_IAM_AUDIENCE`), so one value cannot accept both the admin and the storefront client (claims SAD §11). mnd-system-webapp (its ADR-001 D4) is a third web client.

## Decision
- **D1.** A setting `iam.sso.access-token-extra-audiences` (environment variable `IAM_ACCESS_TOKEN_EXTRA_AUDIENCES`, comma-separated, default empty) lists audiences added to every **person** access token (authorization code, refresh, Zalo token exchange) next to the issuing client id. Empty = behaviour unchanged.
- **D2.** The client id stays in `aud`, first; added values follow in configured order, without duplicates. A blank entry fails startup.
- **D3.** Here the value is `store-api`; the operator sets `STORE_IAM_AUDIENCE=store-api` in store-api. `claims_version` stays 1 (the list only gains elements).
- **D4.** ID tokens are unchanged (their audience is the client id, as the OIDC specification requires). `IAM_OIDC_AUDIENCE` in store-api stays the client id.
- **D5.** Machine tokens (client credentials: service, POS) keep their own client id only. **Confirmed by user decision 2026-12-04 (I4) and confirmed by user decision 2026-12-05 (batch):** the decision speaks of person tokens; store-api rejects `client_kind` tokens on its person path anyway.

## Rejected
(b) store-api accepts a list of audiences; (c) leave as is (user decision).
