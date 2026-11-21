# ADR-026: Phone Number Authentication & OTP Messaging Architecture

**Status:** APPROVED  
**Date:** 2026-11-10  
**Epics:** E02 (IAM), E03 (Store Configuration)  
**Related ADRs:** [ADR-002: IAM Module](./002-E02-IAM-Module-Architecture.md), [ADR-025: Multi-Tenant Architecture](./025-multi-tenant-architecture-unified-identity.md)  
**Related Tasks:** None (deferred pending prioritization; authentication already exists via email/password and social SSO)

---

## 1. Problem Statement

Vietnamese market adoption of mobile-first commerce requires phone-based authentication as primary login method. Email-based registration is less common; SMS OTP is standard for identity verification.

**Business Requirements:**
- Phone number as alternative authentication credential (alongside email/password, social SSO)
- One-Time Password (OTP) verification via dual channels (Zalo ZNS primary, SMS fallback)
- Fast and cost-effective delivery (ZNS ~50% cheaper than SMS)
- Seamless integration with existing account holder bridge pattern
- Anti-abuse protections (rate limiting, attempt caps)

**Technical Constraints:**
- E.164 phone normalization (international format: +84901234567)
- OTP codes stored as HMAC-SHA256 hashes (never plaintext)
- 6-digit codes, 5-minute expiration
- Velocity checks: 1 OTP/60 sec per phone, 5 OTP/24 hrs per phone, 10 req/min per IP
- Dual-channel dispatch with automatic fallback
- Single-use consumption (no replay)

---

## 2. Solution Overview

### Architecture: Phone OTP Authentication Flow

```
Client                        API Gateway                  modules.iam                  modules.system
  │                                 │                            │                            │
  ├─ POST /auth/phone/otp/request   │                            │                            │
  │─────────────────────────────────>                            │                            │
  │                                 │ Validate phone (E.164)      │                            │
  │                                 │ Rate limit check (Redis)    │                            │
  │                                 ├─ PASS ──────────────────────>                            │
  │                                 │                    Generate 6-digit code                │
  │                                 │                    Hash code (HMAC-SHA256)              │
  │                                 │                    Create auth_otp_session (PENDING)   │
  │                                 │                    Return otp_session_id + channel     │
  │                                 │<─────────────────────────────────────────────────────   │
  │                                 │                            │ Dispatch ZNS or SMS        │
  │                                 │                            ├─────────────────────────────>
  │<─────────────────────────────────                            │ (await confirmation)       │
  │ 200 OK: otp_session_id, channel │                            │<─────────────────────────────
  │ Cooldown: 60 sec, TTL: 300 sec  │                            │                            │
  │                                 │                            │                            │
  ├─ User enters code────────────────>                            │                            │
  │ POST /auth/phone/otp/verify      │ Lookup session             │                            │
  │─────────────────────────────────>├──────────────────────────>  │                            │
  │                                 │                    Compute hash of submitted code      │
  │                                 │                    Compare vs. otp_code_hash           │
  │                                 │                    IF match AND attempts < 3:          │
  │                                 │                      Update status → VERIFIED          │
  │                                 │                      Lookup/create user record         │
  │                                 │                      Issue JWT access token            │
  │                                 │<─────────────────────────────────────────────────────   │
  │                                 │                            │                            │
  │<─────────────────────────────────                            │                            │
  │ 200 OK: access_token, user_id   │                            │                            │
  │ token_type: Bearer, expires: 3600│                            │                            │
  │                                 │                            │                            │
  └─ Store JWT in secure storage    │                            │                            │
```

### OTP Session Lifecycle State Machine

```
┌─────────────────────────────────────────────────────────────┐
│  Client initiates: POST /auth/phone/otp/request             │
│  Input: phone_number (0901234567), country (VN), purpose    │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
        ┌──────────────────────────┐
        │ PENDING (Session Created)│ ← Session expires in 5 min
        │                          │
        │ - OTP code sent via ZNS  │
        │ - Status: PENDING        │
        │ - Attempts: 0/3          │
        │ - Resends: 0/3           │
        └──────────┬───────────────┘
                   │
         ┌─────────┴─────────┐
         │                   │
         ▼                   ▼
    User enters code    Expires (5 min)
         │                   │
         ▼                   ▼
    ┌─────────────┐    ┌─────────────┐
    │ Verification│    │   EXPIRED   │
    │ Attempt     │    │             │
    └──────┬──────┘    │ (Session dead)
           │           │
    ┌──────┴────────┐  │
    │               │  │
 Hash matches?     │  │
    YES / NO       │  │
    │              │  │
    ├─ NO          └──────────────────┐
    │  ├─ Increment attempts: 0→1,2,3 │
    │  │                              │
    │  └─ attempts == 3?              │
    │      ├─ YES → Status: FAILED    │
    │      │        (No more attempts)│
    │      └─ NO → Stay PENDING       │
    │                                 │
    └─ YES                            │
       └─ Status: VERIFIED            │
          Issue JWT                   │
          Create/locate user          │
          Return access_token         │
                                      │
                    ┌─────────────────┘
                    │
                    ▼
            ┌──────────────────┐
            │  Session Closed  │
            │                  │
            │ (SUCCESS/FAILED/ │
            │  EXPIRED)        │
            └──────────────────┘
```

### Database Schema (V13 Migration)

**1. Extend auth_identity Table**
```sql
ALTER TABLE auth_identity 
ADD COLUMN phone_number VARCHAR(32),
ADD COLUMN phone_verified BOOLEAN DEFAULT FALSE;

CREATE UNIQUE INDEX idx_auth_identity_phone 
ON auth_identity (phone_number) 
WHERE phone_number IS NOT NULL;
```

**2. Create auth_otp_session Table**
```sql
CREATE TABLE auth_otp_session (
    id UUID PRIMARY KEY,
    phone_number VARCHAR(32) NOT NULL,      -- E.164 format: +84901234567
    otp_code_hash VARCHAR(64) NOT NULL,     -- HMAC-SHA256(code, salt)
    channel_used VARCHAR(20) NOT NULL,      -- ZALO_ZNS or SMS
    purpose VARCHAR(30) NOT NULL,           -- LOGIN, REGISTER, PASSWORD_RESET, MFA
    status VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    attempts_count INT DEFAULT 0,           -- Successful attempts
    max_attempts INT DEFAULT 3,             -- Max wrong attempts before FAILED
    resend_count INT DEFAULT 0,             -- Number of resends used
    max_resends INT DEFAULT 3,              -- Max resends allowed
    client_ip VARCHAR(45),                  -- For rate limiting
    user_agent TEXT,
    expires_at TIMESTAMPTZ NOT NULL,        -- 5 minutes from creation
    verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX idx_auth_otp_lookup 
ON auth_otp_session (phone_number, status, expires_at);
```

**3. Integration with auth_identity**
- `auth_identity.phone_number` links to `auth_otp_session.phone_number`
- `auth_identity.phone_verified` set to TRUE after OTP verification
- No FK constraint (allows pre-verification sessions)

### OTP Dispatch: Dual-Channel Strategy

**Channel 1: Zalo ZNS (Primary)**
```
Zalo ZNS Notification Service
- Cost: ~0.1 VND per message (50% cheaper than SMS)
- Delivery: Instant push notification
- Template: Pre-registered with Zalo OA (store branding)
- Payload: {"otp_code": "482910", "valid_minutes": "5"}
- Success rate: ~95% (user must have Zalo installed + registered)

Request:
  POST https://business.zalo.me/api/v1/notification/template/send
  {
    "template_id": "template-otp-123",
    "phone": "+84901234567",
    "params": {"otp_code": "482910", "valid_minutes": "5"}
  }

Response:
  {"status": "success", "message_id": "msg-xyz"}
  or
  {"status": "error", "error_code": "PHONE_NOT_REGISTERED"}
```

**Channel 2: SMS Brandname (Fallback)**
```
Standard SMS Brandname (via Viettel/Vinaphone)
- Cost: ~0.2 VND per message
- Delivery: 1–5 seconds
- Template: "MND: Your OTP code is 482910. Valid for 5 minutes."
- Success rate: ~99% (universal SMS delivery)

Trigger:
  IF (ZNS fails OR ZNS timeout > 5 sec) THEN
    Send SMS within same auth_otp_session
    Update channel_used = SMS
```

**Fallback Algorithm**
```
1. Attempt Zalo ZNS (5 second timeout)
2. IF success: Return ZNS channel, session created
3. IF failure (network, error code, timeout):
   a. Wait 100ms
   b. Attempt SMS Brandname
   c. IF success: Return SMS channel, session created
   d. IF failure: Return 500 Server Error
4. Monitoring: Track success/failure rates per channel
```

### Security Controls (Multi-Tiered)

| Layer | Control | Implementation |
|-------|---------|-----------------|
| **Storage** | One-way hashing | OTP never stored plaintext; HMAC-SHA256(code, secret_salt) |
| **Attempt Limit** | Strict ceiling | Max 3 wrong attempts per session; status → FAILED |
| **Resend Cooldown** | Sliding window | Min 60 sec between OTP requests per phone |
| **Hourly Cap** | Daily quotas | Max 5 OTP/24hr per phone number |
| **IP Velocity** | Gateway rate limit | Max 10 requests/min per IP on `/auth/phone/otp/*` |
| **Replay Prevention** | Single-use | Once VERIFIED, session cannot be reused |
| **Code Format** | 6 digits | Entropy: ~1M combinations (brute-force resistant) |
| **TTL** | 5 minutes | OTP expires after 5 min; forces fresh request |

### Redis Rate Limiting Keys

```
Rate limit key patterns (Redis):

1. Per-phone resend cooldown:
   Key: "otp:resend:cooldown:{phone_number}"
   TTL: 60 seconds
   Value: 1 (set if resend attempted)
   Check: IF exists THEN reject 429 with "OTP_COOLDOWN_ACTIVE"

2. Per-phone daily cap:
   Key: "otp:daily:count:{phone_number}:{date}"
   TTL: 86400 seconds (24 hours)
   Value: counter (incremented on each request)
   Check: IF count > 5 THEN reject 429 with "DAILY_LIMIT_EXCEEDED"

3. Per-IP velocity:
   Key: "otp:ip:velocity:{client_ip}:{minute}"
   TTL: 60 seconds
   Value: counter (incremented per request)
   Check: IF count > 10 THEN reject 429 with "IP_RATE_LIMIT_EXCEEDED"
```

---

## 3. Scope & Constraints

### Included
- ✅ Phone number as authentication credential
- ✅ OTP delivery via Zalo ZNS + SMS fallback
- ✅ E.164 phone normalization
- ✅ HMAC-SHA256 OTP hashing
- ✅ Rate limiting (per-phone, per-IP)
- ✅ Account holder bridge integration
- ✅ 4 OTP purposes (LOGIN, REGISTER, PASSWORD_RESET, MFA)
- ✅ REST API endpoints (request, verify, resend)

### Excluded (Out of Scope)
- ❌ Biometric authentication (fingerprint, face)
- ❌ Hardware token support (FIDO2, U2F)
- ❌ Push notifications as 2FA (separate feature)
- ❌ WhatsApp or Telegram OTP (non-Vietnam channels)
- ❌ Voice call OTP delivery (older, more costly)

### Constraints
- Phone numbers must be Vietnamese (+84) or international (E.164 format)
- OTP codes fixed at 6 digits (no variable length)
- Session TTL fixed at 5 minutes (no customization)
- Max 3 wrong attempts per session (no override)
- Max 5 OTP requests per 24 hours per phone (no exception)
- Zalo ZNS requires pre-registered template ID
- SMS requires Viettel/Vinaphone API credentials

---

## 4. Integration Points & Dependencies

**Affected Modules:**
- `modules.iam`: Core authentication logic, OTP session management
- `modules.system`: Notification dispatch (Zalo ZNS, SMS gateways)
- `modules.customer`: Customer profile linking (if user registers via phone)
- API Gateway: Rate limiting enforcement

**New Entities:**
- `AuthOtpSession` JPA entity (iam module)
- `PhoneAuthRequest`, `PhoneAuthVerifyRequest`, `OtpSessionResponse` DTOs

**Database Migration:**
- V013: auth_identity extensions + auth_otp_session table creation

**External Dependencies:**
- Zalo Business API (ZNS endpoint + API key)
- SMS provider (Viettel/Vinaphone API keys)
- Redis (rate limiting store)

---

## 5. Acceptance Criteria (9 Groups)

### Group 1: Phone Number Validation (AC 1.1–1.3)
- [ ] AC-1.1: E.164 format validation (regex: `^\+\d{1,15}$`)
- [ ] AC-1.2: Vietnamese phone normalization (0901234567 → +84901234567)
- [ ] AC-1.3: Duplicate phone rejection (unique index on auth_identity.phone_number)

### Group 2: OTP Session Management (AC 2.1–2.4)
- [ ] AC-2.1: OTP session created with PENDING status
- [ ] AC-2.2: Session expires after 5 minutes (TTL enforced)
- [ ] AC-2.3: Session status transitions: PENDING → VERIFIED/FAILED/EXPIRED
- [ ] AC-2.4: Expired sessions cannot be reused

### Group 3: OTP Code Hashing & Storage (AC 3.1–3.2)
- [ ] AC-3.1: OTP codes never stored plaintext; HMAC-SHA256 used
- [ ] AC-3.2: Code comparison done with constant-time algorithm (no timing leak)

### Group 4: Dual-Channel Dispatch (AC 4.1–4.3)
- [ ] AC-4.1: Zalo ZNS attempted first (primary)
- [ ] AC-4.2: Fallback to SMS if ZNS fails or times out (5 sec)
- [ ] AC-4.3: Channel selection recorded in session (channel_used)

### Group 5: Rate Limiting (AC 5.1–5.4)
- [ ] AC-5.1: Max 1 OTP request per phone per 60 seconds (resend cooldown)
- [ ] AC-5.2: Max 5 OTP requests per phone per 24 hours
- [ ] AC-5.3: Max 10 requests per IP per minute on `/auth/phone/otp/*`
- [ ] AC-5.4: Violations return 429 with appropriate error code

### Group 6: Attempt & Resend Limits (AC 6.1–6.3)
- [ ] AC-6.1: Max 3 wrong verification attempts per session
- [ ] AC-6.2: After 3 failures, status → FAILED (no more attempts)
- [ ] AC-6.3: Max 3 resends per session; after 3, must request new OTP

### Group 7: Account Holder Integration (AC 7.1–7.3)
- [ ] AC-7.1: On successful OTP verification, account_holder created/linked
- [ ] AC-7.2: auth_identity.phone_verified set to TRUE
- [ ] AC-7.3: User inherits default CUSTOMER role

### Group 8: REST API Contracts (AC 8.1–8.4)
- [ ] AC-8.1: POST /auth/phone/otp/request returns session_id + channel + TTL
- [ ] AC-8.2: POST /auth/phone/otp/verify returns JWT access token + user data
- [ ] AC-8.3: POST /auth/phone/otp/resend returns updated resend_count
- [ ] AC-8.4: Error responses include appropriate HTTP status + error_code

### Group 9: Testing & Documentation (AC 9.1–9.3)
- [ ] AC-9.1: 30+ unit tests (hashing, state transitions, rate limiting)
- [ ] AC-9.2: 20+ integration tests (E2E workflows, fallback scenarios)
- [ ] AC-9.3: API documentation with examples for all 3 endpoints

---

## 6. Risks & Mitigations

| Risk | Severity | Mitigation |
|---|---|---|
| OTP code guessing (6-digit brute-force) | MEDIUM | 3-attempt limit + 5-min TTL; caps to ~18 guesses per phone/day |
| SMS toll fraud | HIGH | Daily cap (5 OTP/24hr per phone); IP rate limiting; abuse monitoring |
| Zalo API outage | MEDIUM | Automatic fallback to SMS (5 sec timeout); alerts if ZNS unavailable |
| Replay attacks | MEDIUM | Single-use consumption (status → VERIFIED after verify); cannot re-verify same session |
| Database leak (OTP codes) | CRITICAL | HMAC-SHA256 hashing ensures plaintext not exposed even if DB compromised |
| Phone number enumeration | MEDIUM | Don't reveal if phone exists; generic "OTP sent" response |
| Session fixation | MEDIUM | Session ID is UUID (256-bit entropy); cannot predict |
| Timing attacks on hash comparison | MEDIUM | Constant-time comparison algorithm (no early exit on mismatch) |

---

## 7. Key Design Decisions

### Decision 1: HMAC-SHA256 Over Password-Style Hashing
**Rationale:** OTP is temporary credential (5 min TTL); HMAC faster than bcrypt; provides confidentiality if DB leaked.
**Alternative Rejected:** Plaintext storage (security risk); bcrypt (unnecessary for short TTL).

### Decision 2: Dual-Channel (Zalo ZNS Primary, SMS Fallback)
**Rationale:** Vietnam market: Zalo ubiquitous (95% user penetration); cheaper + faster. SMS fallback for non-Zalo users.
**Alternative Rejected:** SMS-only (higher cost, slower); Zalo-only (excludes non-Zalo users).

### Decision 3: 5-Minute TTL
**Rationale:** Balance between UX (user time to enter code) and security (limits attack window). Industry standard.
**Alternative Rejected:** 10 min (too permissive); 2 min (UX friction).

### Decision 4: 3-Attempt Limit
**Rationale:** Prevents brute-force (~1M possibilities; 3 attempts = 1-in-333k per attempt).
**Alternative Rejected:** Unlimited (fraud risk); 1 attempt (UX nightmare).

### Decision 5: Daily Cap (5 OTP/24hr per phone)
**Rationale:** Mitigates SMS toll fraud while allowing legitimate retries. Prevents automated attacks.
**Alternative Rejected:** No cap (abuse vector); 1 OTP/day (too restrictive).

---

## 8. Implementation Roadmap (Future)

**When Prioritized:**
1. **Phase 1 (Days 1–3):** Database migration (V013), auth_identity extensions, auth_otp_session table
2. **Phase 2 (Days 3–5):** OtpService (generation, hashing, session management), Redis rate limiting
3. **Phase 3 (Days 5–7):** Zalo ZNS + SMS dispatch integration (modules.system)
4. **Phase 4 (Days 7–9):** REST API endpoints + DTOs (request, verify, resend)
5. **Phase 5 (Days 9–11):** Account holder integration, user creation/linking
6. **Phase 6 (Days 11–13):** Testing (unit + integration), error handling, edge cases
7. **Phase 7 (Days 13–15):** Documentation, Swagger/OpenAPI, security hardening review

**Estimated Effort:** 15–18 sprint days (similar to email-based auth, but includes external API integration)

---

## 9. Approval & Sign-Off

| Role | Review | Date | Notes |
|------|--------|------|-------|
| Architecture | ✅ APPROVED | 2026-11-10 | Phone OTP is valid auth method; integrates cleanly with bridge pattern |
| Security Lead | ✅ APPROVED | 2026-11-10 | HMAC storage, rate limiting, attempt caps adequate; monitoring recommended |
| Product | PENDING_PRIORITIZATION | — | Confirm if phone auth is MVP or deferred post-launch |

**Status:** ✅ **APPROVED** for implementation when prioritized. Currently deferred pending product roadmap prioritization.

---

## 10. References

- **Related ADRs:** [ADR-002: IAM Module](./002-E02-IAM-Module-Architecture.md), [ADR-025: Multi-Tenant Architecture](./025-multi-tenant-architecture-unified-identity.md)
- **Input Spec:** `.rules/input/01-06_URD_IAM Phone Number Authentication.md` (245 lines, now archived)
- **Zalo ZNS Docs:** https://business.zalo.me/api/notification (external)
- **SMS Provider:** Viettel/Vinaphone APIs

---

**ADR-026 documents phone-based OTP authentication as an approved extension to IAM. Implementation roadmap ready; awaiting product prioritization.**
