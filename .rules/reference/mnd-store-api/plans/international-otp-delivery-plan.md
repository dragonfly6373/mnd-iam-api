# Plan: International OTP Delivery (Asia)

## 1. Scope & References
- **Owner:** not assigned and Claude Code
- **Parent Roadmap/Epic:** [Epic Implementation Index](../tasks/README.md). The IAM epic is archived ([completed/02-iam.md](../tasks/completed/02-iam.md)), so this plan is linked from the active task [E02-T07](../tasks/completed/E02-T07-phone-otp-authentication.md).
- **Proposed task ID:** `E02-T11 International OTP delivery`. *Proposed, not yet authorized*; it is created in Phase 0 on approval.
- **Objective:** Users whose phone is in an Asian country other than Vietnam can verify a phone, pass the new-device check, and confirm critical changes. Codes go by SMS through a provider chosen per country. The ADR-029 OTP engine stays the single source of codes, limits, and audit.
- **Boundaries:**
  - IAM module only, through the existing `PhoneOtpDelivery` SPI. No engine fork.
  - Each provider is a new HTTP adapter. No broker, gateway service, or frontend.
  - ADR-029 limits stay in force; this plan adds stricter international controls.
  - Vietnam stays on Zalo only (I5).
  - E15-T04 notifications stay separate.
  - Excluded: voice OTP, Telegram, push OTP, and countries outside Asia. WhatsApp and KakaoTalk are deferred (I4).
- **Canonical References:** [IAM SAD §9.1](../docs/02-1_SAD_IAM_Management.md); [ADR-010 §9](../adr/010-System-Infrastructure-Utilities-Architecture.md) (Twilio named for SMS notifications).
- **Associated ADRs:** [ADR-029](../adr/029-zalo-otp-verification-step-up.md) (approved; §2.2 requires a new ADR for any new channel) and [ADR-026](../adr/026-phone-number-authentication-otp.md). **ADR-030** is drafted in Phase 0.

## 2. Current State (verified 2026-11-11)
- `OtpChallengeService` issues every code. It hashes codes, enforces the 60 s cooldown, the **2 per 5 min** burst limit, and the 5 per 24 h cap per phone and per identity, and serializes work per phone with an advisory lock.
- `PhoneOtpDelivery` is resolved as a single bean through `getIfAvailable()`, so more than one channel or provider needs a router.
- `PhoneVerificationService` rejects every non-VN number. `PhoneNumberNormalizer` validates only E.164 length for non-VN numbers.
- V031 sets `CK_auth_otp_challenge_channel IN ('ZALO_ZNS')`, so a new channel needs a forward migration.
- `pom.xml` has no SMS library. The existing carrier adapters call HTTP APIs with `RestTemplate`.

## 3. Decisions (user answers 2026-11-11)
| ID | Decision | Status |
|---|---|---|
| I1 | Target **Asian countries**: UN geoscheme Asia (Eastern, South-Eastern, Southern, Central, Western), minus Vietnam (Zalo) and minus sanctioned or unservable countries (Iran, North Korea, Syria). Russia is excluded as UN Eastern Europe. A country is *eligible* from this list but sends only after its readiness gate (§5) passes; the default is deny. | Answered; scope interpretation to confirm (I11) |
| I2 | **At least one provider per country**, suggested in §4: a pan-Asia aggregator covering every country, plus a local provider where the market needs one. | Suggestions below; provider choice to confirm (I12) |
| I3 | **IAM generates and hashes the code.** Providers only carry the message, and no provider Verify API is used. | Final |
| I4 | **WhatsApp deferred**, as is KakaoTalk, Korea's equivalent of Zalo ZNS. SMS only. | Final |
| I5 | **Vietnam stays Zalo-only.** VN numbers never use SMS. | Final |
| I6 | **TOTP may satisfy `STEP_UP`** when no phone is reachable. Depends on E02-T07 Phase 3. | Final |
| I7 | **Add `libphonenumber`** (Apache-2.0) for per-country validation, line type, and region. | Final; recorded in ADR-030 |
| I8 | Messages in **English (default) plus the country's local language**. The language comes from the user's preference when set, otherwise from the phone country (§4 column). | Final |
| I9 | **Reject VoIP** numbers for account phones and allow them for contact phones. Reject premium-rate and shared-cost numbers everywhere. | Final |
| I10 | **Caps:** 100 sends per hour and 500 per day per country, and 2,000 per day across all international sends. These are configurable and apply on top of ADR-029 §3. | Final |

**Still open (Phase 0):**
- **I11:** Confirm the I1 interpretation. In particular, should Western Asia (Gulf states, Turkey, Israel, Caucasus) and Central Asia be included, and is Cyprus treated as Asia?
- **I12:** Pick the pan-Asia aggregator. *Recommended:* **Infobip** as primary, for direct operator connections across Asia and the Middle East and a published Asia registration process, with **Twilio** as secondary to match ADR-010.
- **I13:** Within SMS, may a send fail over from the primary to the secondary provider for the same country? This is provider failover, not the channel fallback rejected in I5. *Recommended:* yes, once per send, only on a provider-side error before acceptance, and only to a provider already registered for that country.
- **I14:** Priority countries for the first wave. Each local adapter costs an implementation step, so rank them by expected users. *Recommended first wave:* aggregator-only countries plus India (MSG91), because of DLT.
- **I15:** Who supplies and owns the local-language template texts? Several countries require the exact text to be registered (India DLT, China, Thailand, the Philippines), so the wording must be final before registration.

## 4. Country Coverage and Provider Suggestions
"Aggregator" means the I12 primary, with the secondary as backup.

**How to read the table:**
- *Local* providers are suggestions from general market knowledge and vendor documentation. Confirm each one by test sends before you commit to it.
- *Registration* lists the main known prerequisite. Rules change, so re-check with the chosen provider at onboarding.
- *Lang* is the local template language in addition to English.

### Eastern Asia
| Country | Code | Suggested provider(s) | Registration / notes | Lang |
|---|---|---|---|---|
| China | +86 | Local: Alibaba Cloud SMS or Tencent Cloud SMS | Signature and template approval, usually needing a Chinese entity. **Blocked until a local entity exists.** | zh-Hans |
| Hong Kong | +852 | Aggregator | SMS Sender Registration Scheme for registered sender IDs | zh-Hant |
| Macau | +853 | Aggregator | | zh-Hant |
| Taiwan | +886 | Local: Mitake or Every8d; aggregator backup | | zh-Hant |
| Japan | +81 | Local: Media4u or KDDI Message Cast; aggregator backup | Domestic routes deliver far better than international ones | ja |
| South Korea | +82 | Local: NHN Cloud SMS or Solapi; aggregator backup | Caller number must be pre-registered | ko |
| Mongolia | +976 | Aggregator | | mn |

### South-Eastern Asia
| Country | Code | Suggested provider(s) | Registration / notes | Lang |
|---|---|---|---|---|
| Singapore | +65 | Aggregator | SGNIC Sender ID Registry; unregistered IDs are labelled "Likely-SCAM" | en |
| Malaysia | +60 | Aggregator | Numeric sender on some networks; avoid URLs | ms |
| Indonesia | +62 | Aggregator (Infobip local routes); local option: Zenziva | Sender ID pre-registration; sources disagree, so confirm | id |
| Philippines | +63 | Aggregator; local option: Semaphore or M360 | Per-telco registration (Globe, Smart) with a letter of authorization; foreign-entity senders may be rejected | fil |
| Thailand | +66 | Local: ThaiBulkSMS; aggregator backup | Sender pre-registration including content sample and URL review | th |
| Cambodia | +855 | Aggregator | | km |
| Laos | +856 | Aggregator | | lo |
| Myanmar | +95 | Aggregator | Check current provider availability | my |
| Brunei | +673 | Aggregator | | ms |
| Timor-Leste | +670 | Aggregator | | pt |

### Southern Asia
| Country | Code | Suggested provider(s) | Registration / notes | Lang |
|---|---|---|---|---|
| India | +91 | Local: MSG91; aggregator backup (via its DLT registration) | **DLT** registration of entity, header, and template is mandatory; the template text must match exactly | hi |
| Pakistan | +92 | Aggregator | Registration requirements are operator-dependent | ur |
| Bangladesh | +880 | Local: SSL Wireless; aggregator backup | Sender ID registration form | bn |
| Sri Lanka | +94 | Local: Notify.lk or Dialog; aggregator backup | | si |
| Nepal | +977 | Local: Sparrow SMS; aggregator backup | | ne |
| Bhutan | +975 | Aggregator | | dz |
| Maldives | +960 | Aggregator | | dv |
| Afghanistan | +93 | Aggregator | Check current provider availability | ps |

### Central Asia
| Country | Code | Suggested provider(s) | Registration / notes | Lang |
|---|---|---|---|---|
| Kazakhstan | +7 (6xx, 7xx) | Aggregator | Shares +7 with Russia; route by `libphonenumber` region, not by prefix | kk |
| Uzbekistan | +998 | Local: Eskiz; aggregator backup | | uz |
| Kyrgyzstan | +996 | Aggregator | | ky |
| Tajikistan | +992 | Aggregator | | tg |
| Turkmenistan | +993 | Aggregator | Check current provider availability | tk |

### Western Asia
| Country | Code | Suggested provider(s) | Registration / notes | Lang |
|---|---|---|---|---|
| Saudi Arabia | +966 | Local: Unifonic; aggregator backup | Sender ID registration required | ar |
| United Arab Emirates | +971 | Local: Unifonic; aggregator backup | Sender ID registration required | ar |
| Qatar | +974 | Aggregator | | ar |
| Kuwait | +965 | Aggregator | | ar |
| Bahrain | +973 | Aggregator | | ar |
| Oman | +968 | Aggregator | | ar |
| Jordan | +962 | Aggregator | | ar |
| Iraq | +964 | Aggregator | | ar |
| Lebanon | +961 | Aggregator | | ar |
| Yemen | +967 | Aggregator | Check current provider availability | ar |
| Palestine | +970 | Aggregator | | ar |
| Israel | +972 | Aggregator | | he |
| Turkey | +90 | Local: Netgsm; aggregator backup | | tr |
| Georgia | +995 | Aggregator | | ka |
| Armenia | +374 | Aggregator | | hy |
| Azerbaijan | +994 | Aggregator | | az |
| Cyprus | +357 | Aggregator | Treated as Asia per UN; confirm in I11 | el |

**Excluded:** Vietnam (+84, Zalo per I5); Iran, North Korea, and Syria (sanctions; major providers do not serve them).

**Local adapters this table implies** (each is its own work item, ordered by I14): MSG91 (India), NHN Cloud or Solapi (Korea), Media4u or KDDI (Japan), Mitake (Taiwan), ThaiBulkSMS (Thailand), Unifonic (Gulf), Netgsm (Turkey), SSL Wireless (Bangladesh), Sparrow (Nepal), Notify.lk (Sri Lanka), Eskiz (Uzbekistan), and Alibaba or Tencent (China, blocked). The first wave needs only the aggregator, because every eligible country has aggregator coverage.

## 5. Proposed Design
1. **Route table per country.** Configuration keyed by ISO region (from `libphonenumber`) holds:
   - `enabled`;
   - `channel` (`SMS`);
   - an ordered provider list (primary, then secondary per I13);
   - the sender ID per provider;
   - the template language;
   - optional per-country caps.

   `PhoneOtpChannelRouter` resolves `+84` to `ZALO_ZNS`. It resolves an enabled region to the first available provider and anything else to `400 Phone country is not supported`. The engine records the actual provider on the challenge.
2. **Provider SPI.** Each provider implements `SmsOtpProvider` (`providerId()`, `send(phone, message, trackingId)`). The router wraps providers into the `PhoneOtpDelivery` that the engine already calls. Adapters use `RestTemplateBuilder` with a 5 s timeout, are disabled unless their `IAM_OTP_SMS_<PROVIDER>_ENABLED=true`, fail startup when enabled but incomplete, and never log the code.
3. **Readiness gate per country.** A country sends only when all of these hold:
   - `enabled=true`;
   - its provider adapter is enabled;
   - a sender ID is configured;
   - a template exists for its language.

   Startup logs ERROR and refuses to enable a misconfigured country, following the ADR-028 startup-check pattern.
4. **Templates (I8, I15).** Templates are keyed by language and hold the brand, the code, and the 5-minute expiry. English is the fallback when no local text is registered. Where a country registers exact template text, the configured text is the registered text and must not drift.
5. **Validation (I7, I9).** `libphonenumber` checks per-region validity and line type:
   - account phone: mobile only;
   - contact phone: mobile or VoIP;
   - premium-rate and shared-cost numbers are always rejected.

   Routing uses the region, not the dialing prefix, which matters for +7.
6. **Fraud controls (I10).** The engine enforces per-country hourly and daily caps and the global international daily ceiling, under a per-country advisory lock added to the existing phone lock. The ceiling fails closed with `503` and an ERROR log, and every cap rejection is logged as a structured warning.
7. **Schema.** A forward migration:
   - widens `CK_auth_otp_challenge_channel` to include `SMS`;
   - adds `region_code` (ISO) and `provider` columns;
   - backfills existing rows to `VN` / `zalo_zns`;
   - indexes (`region_code`, `created_at`).
8. **TOTP for step-up (I6).** After E02-T07 Phase 3, a `STEP_UP` challenge can be completed with an enabled TOTP factor instead of an OTP, so users without a reachable phone can still confirm critical changes.

## 6. Work Breakdown Structure
### Phase 0: Decisions
- [x] I1–I10 answered (2026-11-11).
- [ ] Answer I11–I15.
- [ ] Draft ADR-030 "International OTP delivery for Asia (amends ADR-029 §2.2/§2.4)", index it, and get approval.
- [ ] Authorize `E02-T11` and create its active brief (CONTEXT §6A).

### Phase 1: Routing, validation, schema (no live provider)
- [ ] Add `libphonenumber`. Move `PhoneNumberNormalizer` onto it, keeping the existing VN tests green, and add region and line-type checks.
- [ ] Add the route table config, `PhoneOtpChannelRouter`, the readiness gate, and the startup checks. VN behavior must stay unchanged.
- [ ] Write the forward migration (channel, `region_code`, `provider`, index).
- [ ] Replace the VN-only rejection with the router decision.

### Phase 2: Aggregator adapter (covers every eligible country)
- [ ] Build the `SmsOtpProvider` for the I12 primary, plus the secondary if I13 is yes.
- [ ] Add the English template and the first-wave local-language templates.
- [ ] Verify in the provider sandbox; add env names to `.env.example`.

### Phase 3: Fraud controls
- [ ] Add per-country and global caps with locks, line-type rejection, and structured logging, including a PostgreSQL concurrency test.
- [ ] **Gate:** no production country is enabled before this phase passes.

### Phase 4: Local adapters (one item each, ordered by I14)
- [ ] MSG91 (India, with DLT template IDs)
- [ ] Korea
- [ ] Japan
- [ ] Taiwan
- [ ] Thailand
- [ ] Gulf (Unifonic)
- [ ] Turkey
- [ ] Bangladesh
- [ ] Nepal
- [ ] Sri Lanka
- [ ] Uzbekistan
- [ ] China: only once a local entity exists.

### Phase 5: TOTP for step-up (I6)
- [x] Delivered inside E02-T07 Phase 3 (2026-11-11): `POST /auth/step-up/totp`, sharing the login factor's replay counter and lockout. Recovery codes are not accepted.

## 7. Dependency Graph & Critical Path
- **Done:** E02-T07 Phase 1 (engine, phone verification, V031).
- **Needed for the full objective:** E02-T07 Phase 2 (new-device login) and Phase 3 (step-up). Phases 1–3 here can run beside E02-T07 Phase 2.
- **Critical path:** Phase 0 → 1 → 2 → 3. After that, each country turns on once its registration is complete.
- **External prerequisites:** aggregator and local-provider accounts; per-country sender and template registrations; final local-language template texts (I15); and a Chinese legal entity for China.
- **Coordination:** E15-T04 can reuse the I12 vendor account, but keeps its own adapter and records.

## 8. Phase Verification Gates
- **Entry:** ADR-030 approved, I11–I15 answered, and `E02-T11` authorized.
- **Exit:**
  - Router and normalizer tests cover VN unchanged, each region class (including the +7 split), unsupported and sanctioned countries, line types, and the readiness gate.
  - Each adapter is tested against stubbed HTTP for success, error, timeout, disabled, and failover (I13) cases.
  - The migration test passes on PostgreSQL.
  - Concurrency `*PostgresTest`s show the per-country and global caps hold.
  - `ModuleArchitectureTest` passes.
  - `./run.sh test` passes.
  - `./run.sh test-postgres` passes per module.
  - Each launch country has a recorded sandbox or live send to a test handset.

## 9. Decisions & Progress
- **2026-11-11:** Plan created at the user's request ("TOPT" read as OTP).
- **2026-11-11:** The user answered I1–I10. I2 asked for at least one provider per country, now §4. Those suggestions come from market knowledge and vendor documentation and must be confirmed by test sends. Deriving the plan surfaced five new questions, I11–I15. No code, ADR, or task ID has been created. **Next:** the user answers I11–I15, then ADR-030 is drafted.
