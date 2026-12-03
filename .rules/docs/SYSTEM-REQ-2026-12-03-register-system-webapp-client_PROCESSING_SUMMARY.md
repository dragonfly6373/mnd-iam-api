# Processing summary: SYSTEM-REQ-2026-12-03 register system web app client (SR-01)

Input: `.rules/input/SYSTEM-REQ-2026-12-03-register-system-webapp-client.md` (original in `/contracts/iam-requests/processed/`). Answer: `processed/…register-system-webapp-client.ANSWER.md`.

| Item | Disposition |
|---|---|
| Change 1: client `system-web` | Configuration only (`BrowserClientRegistrar` supports several clients). `E07-T04_CLIENT_ONBOARDING.md` row, `.env.example` names, `application-dev.properties` sample for `http://localhost:5199`. No code, no ADR. |
| Change 2: operator values | Confirmed (ADR-008) in the onboarding row and answer. |
| Q1 renewal | Technically yes (no `offline_access` gate). Policy: OPEN (needs user decision); recommendation in the answer. |
| Q2 `/iam/me` | Store-api side; note `IAM-NOTE-2026-12-03-system-webapp-iam-me.md`. |
| Q3 logout | Supported (`/connect/logout`, `id_token_hint`, any registered client). |
| Q4 step-up owner | IAM must mint; gateway route for `/api/auth/step-up*`: OPEN (needs user decision). |
