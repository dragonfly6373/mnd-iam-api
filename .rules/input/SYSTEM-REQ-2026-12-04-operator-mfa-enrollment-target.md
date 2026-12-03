# SYSTEM-REQ: Where does an operator without MFA enroll a first factor?

- **Type:** Clarification (and possibly a change request)
- **Requested by:** mnd-system-webapp
- **Target:** mnd-iam-api
- **Date:** 2026-12-04
- **Priority:** Medium (the app shows text-only guidance meanwhile; no live blocker)
- **Related system task:** SYS-010 (SR-02)
- **Related backend docs:** IAM `domain/mfa/api/MfaEnrollmentController.java:23-44`, ADR-004 D3/D4

## Problem
An operator whose account has no enabled MFA factor gets an empty `platformPermissions` list (ADR-004 D4) and lands on this app's "Set up multi-factor authentication" state. The enrollment routes (`POST /auth/mfa/enrollment`, `/auth/mfa/enrollment/confirmation`, `/auth/mfa/recovery-codes/rotation`) take a bearer token but are not under `/system/iam/**`, so they are not reachable through the planned gateway rule (decision 25). No operator-facing page is documented.

## Requested change
Tell us which of these is the target, so the app can show a real link or a built screen:
1. an enrollment page hosted by the issuer (give the URL pattern and whether it needs a return URL); or
2. enrollment through the admin web app (give its route); or
3. this app builds the enrollment screen on the existing routes (then the gateway must route `/api/auth/mfa/**` to IAM and the access token of an operator without a factor must be accepted there).

Also: after enrollment the person must sign in again for the factor to count (D4); please confirm the wording "sign out and sign in again" is the intended instruction.

## Constraints and open questions
Until answered the app shows guidance text only and no link.
