# ADR-025: Multi-Tenant Architecture & Unified Identity Model

**Status:** APPROVED  
**Date:** 2026-11-10  
**Epics:** E01 (Foundation), E02 (IAM), E03 (Store Configuration), E10 (API Gateway)  
**Related ADRs:** [ADR-002: IAM Module](./002-E02-IAM-Module-Architecture.md), [ADR-003: Customer Management](./003-E03-Customer-Management-Module-Architecture.md)

---

## 1. Problem Statement

Enterprise commerce platforms require multi-tenancy to serve multiple merchants efficiently. Traditional approaches deploy isolated databases per tenant (expensive) or implement multi-tenancy at the application layer (error-prone, complex).

**Business Requirements:**
- Multiple store tenants share single application runtime
- Strict data isolation per tenant (no cross-tenant leakage)
- Multiple sales channels per store (web, mobile, POS, marketplace)
- Unified identity for customers AND administrators
- Role-based access control (RBAC) across storefronts and admin portals
- API key hierarchy (public vs. secret)

**Technical Constraints:**
- Shared PostgreSQL database (one schema, multiple tenants)
- Context-aware filtering (store_id injected into all queries)
- API Gateway enforcement (tenant context extraction)
- Account holder bridge pattern (security identity ≠ customer profile)
- Zero cross-tenant repository access (strict module boundaries)

---

## 2. Solution Overview

### Architecture: Logical Multi-Tenancy with Context Injection

```
┌────────────────────────────────────────────────────────────┐
│                    External Clients                         │
│  (market-webapp, admin-webapp, mobile-app, POS)             │
└────────────────────────────┬───────────────────────────────┘
                             │
                             ▼
┌────────────────────────────────────────────────────────────┐
│              API GATEWAY (Tenant Enforcement)              │
│                                                             │
│  1. CORS Domain verification                               │
│  2. API Key / JWT validation                               │
│  3. Tenant context resolution (store_id, channel_id)       │
│  4. Context header injection (X-Store-Id, X-Sales-Channel) │
│  5. Rate limiting (per key type)                           │
└────────────────┬─────────────────────────────────────────────┘
                 │
                 ▼
┌────────────────────────────────────────────────────────────┐
│          Spring Application Context                         │
│                                                             │
│  Thread-Local Tenant Context:                              │
│  - X-Store-Id: "uuid-store-001"                            │
│  - X-Sales-Channel-Id: "uuid-channel-web"                  │
│  - X-Account-Holder-Id: "uuid-user-123"                    │
└────────────────┬─────────────────────────────────────────────┘
                 │
          ┌──────┴──────┐
          ▼             ▼
┌──────────────────┐   ┌──────────────────┐
│ Catalog Module   │   │ Cart Module      │
│                  │   │                  │
│ Query pattern:   │   │ Query pattern:   │
│ SELECT * FROM    │   │ SELECT * FROM    │
│ product          │   │ order_cart       │
│ WHERE store_id   │   │ WHERE store_id   │
│ = context        │   │ = context        │
└──────────────────┘   └──────────────────┘
          │                    │
          └────────┬───────────┘
                   ▼
        ┌──────────────────────┐
        │ PostgreSQL Database  │
        │ (Shared, Logical MT) │
        │                      │
        │ All tenants in same  │
        │ schema, but isolated │
        │ via WHERE predicates │
        └──────────────────────┘
```

### Tenant Scoping Hierarchy

```
Store Tenant (root)
  ├─ Store Metadata
  │  ├─ Default Currency (VND)
  │  ├─ Default Locales (en_US, vi_VN)
  │  └─ Default Payment Methods
  │
  ├─ Regions & Localization
  │  ├─ Region (South, North, Central)
  │  ├─ Regional Tax Rules
  │  └─ Regional Payment Providers
  │
  └─ Sales Channels
     ├─ Web Channel (market-webapp)
     │  ├─ CORS domains: example.com, *.example.com
     │  ├─ Stock locations: [WH-HN, WH-SGN]
     │  └─ Publishable API key: pk_live_web_xxx
     │
     ├─ Mobile Channel (iOS/Android app)
     │  ├─ API key: pk_live_mobile_xxx
     │  └─ Stock locations: [WH-HN, WH-SGN, WH-DA]
     │
     ├─ POS Channel (physical terminals)
     │  ├─ API key: pk_live_pos_xxx
     │  └─ Stock locations: [WH-SGN] (single location)
     │
     └─ Marketplace Channel (third-party integration)
        ├─ API key: pk_live_marketplace_xxx
        └─ Stock locations: [WH-MARKETPLACE]
```

### Three-Table Tenant Scoping Pattern

**1. store Table (Root Tenant)**
```sql
CREATE TABLE store (
    id UUID PRIMARY KEY,
    code VARCHAR(50) UNIQUE NOT NULL,           -- 'tenant-001'
    name VARCHAR(255) NOT NULL,                 -- 'Awesome Store Inc.'
    default_currency VARCHAR(3) NOT NULL,       -- 'VND'
    default_locale VARCHAR(10) NOT NULL,        -- 'vi_VN'
    status VARCHAR(30) NOT NULL DEFAULT 'ACTIVE' -- ACTIVE, SUSPENDED, CLOSED
);
```

**2. sales_channel Table (Commercial Touchpoints)**
```sql
CREATE TABLE sales_channel (
    id UUID PRIMARY KEY,
    store_id UUID NOT NULL REFERENCES store(id),
    code VARCHAR(50) NOT NULL,                  -- 'web', 'mobile', 'pos'
    name VARCHAR(255) NOT NULL,
    channel_type VARCHAR(30) NOT NULL,          -- WEB, MOBILE, POS, MARKETPLACE
    status VARCHAR(30) NOT NULL DEFAULT 'ACTIVE'
);
CREATE INDEX idx_sales_channel_store ON sales_channel(store_id);
```

**3. publishable_api_key_sales_channel Table (Key ↔ Channel Binding)**
```sql
CREATE TABLE publishable_api_key_sales_channel (
    publishable_api_key_id UUID NOT NULL REFERENCES api_key(id),
    sales_channel_id UUID NOT NULL REFERENCES sales_channel(id),
    PRIMARY KEY (publishable_api_key_id, sales_channel_id)
);
```

### API Gateway Security Pipeline

**Step 1: CORS Verification**
```
Incoming request:
  Origin: https://www.example.com

Gateway queries:
  SELECT cors_domains FROM sales_channel 
  WHERE id = sales_channel_id

Validation:
  IF origin in cors_domains THEN allow
  ELSE reject 401 Unauthorized
```

**Step 2: API Key Validation (Publishable)**
```
Request header:
  Authorization: Bearer pk_live_web_xxx123

Gateway queries:
  SELECT id, key_type, status FROM api_key
  WHERE key_value = 'pk_live_web_xxx123'

Validation:
  IF key_type = PUBLISHABLE AND status = ACTIVE:
    Extract associated sales_channel_id
    Set X-Sales-Channel-Id header
  ELSE:
    Reject 401 Unauthorized
```

**Step 3: Tenant Context Resolution**
```
From publishable key lookup:
  sales_channel_id = "uuid-channel-web"
  
Query sales_channel:
  SELECT store_id FROM sales_channel
  WHERE id = sales_channel_id

Resolved context:
  X-Store-Id: "uuid-store-001"
  X-Sales-Channel-Id: "uuid-channel-web"
```

**Step 4: Context Header Injection**
```
Forward to downstream controller:
  GET /api/v1/products HTTP/1.1
  X-Store-Id: uuid-store-001
  X-Sales-Channel-Id: uuid-channel-web
  Authorization: Bearer pk_live_web_xxx123
```

**Step 5: Rate Limiting**
```
Redis key: rate:pk_live_web_xxx123:2026-11-10-T00:20Z
Public key quota: 100 requests/minute
Secret key quota: 10,000 requests/minute
Admin session quota: unlimited

Increment counter; if exceeded, return 429 Too Many Requests
```

### Account Holder Bridge Pattern

```
┌─────────────────────────────────────────────────────────┐
│         modules.iam (Identity & Access)                 │
│                                                         │
│  user ────────── auth_identity ─────── user_rbac_role  │
│   │              (password hash)        (STORE_ADMIN,   │
│   │                                      INVENTORY_*) │
│   │                                                     │
│   └───────────────┬─────────────────────────────────────┤
│                   │                                     │
│           account_holder (CENTRAL BRIDGE)              │
│           (unified identity anchor)                    │
│                   │                                     │
└───────────────────┼─────────────────────────────────────┘
                    │
        ┌───────────┴───────────┐
        ▼                       ▼
┌──────────────────┐   ┌──────────────────┐
│ modules.customer │   │ modules.payment  │
│                  │   │                  │
│ customer         │   │ wallet           │
│   ↓              │   │ transaction_ledge│
│ customer_        │   │                  │
│ account_holder   │   │ (Future uses)    │
│ (FK to IAM)      │   │                  │
└──────────────────┘   └──────────────────┘
```

**Key Pattern Elements:**

1. **Single Identity Source:** `account_holder` created at user registration; lives in IAM
2. **Multiple Profiles:** Same account_holder can have:
   - Customer profile (buyer on storefront)
   - Admin profile (staff on admin-webapp)
   - Both (user with dual roles)
3. **No Duplicate Credentials:** One password per account_holder, regardless of roles
4. **Decoupled Authorization:** IAM owns roles (STORE_ADMIN, WAREHOUSE_OP), modules own access rules

### RBAC Permission Matrix

| User Role | Frontend | API Pattern | Methods | Tenant Scope |
|-----------|----------|-------------|---------|--------------|
| **Publishable Key** | market-webapp | `/products/*`, `/categories/*` | GET | X-Sales-Channel-Id |
| **Customer (JWT)** | market-webapp | `/customers/me/*`, `/orders/me/*` | GET, POST | X-Account-Holder-Id |
| **Store Admin** | admin-webapp | `/admin/products/*` | GET, POST, PUT, PATCH, DELETE | X-Store-Id |
| **Warehouse Op** | warehouse-webapp | `/admin/inventory/*` | GET, POST, PATCH | X-Store-Id |
| **Super Admin** | system-webapp | `/system/stores/*` | * | * (no tenant filter) |
| **Secret Key** | Backend API | All patterns (conditional) | * (conditional) | X-Store-Id |

---

## 3. Core Governance Rules

### Rule 1: Mandatory Tenant Scoping on All Entities

**Every tenant-owned entity must include explicit scoping columns:**

```sql
-- CORRECT: Product scoped to store
CREATE TABLE product (
    id UUID PRIMARY KEY,
    store_id UUID NOT NULL REFERENCES store(id),
    name VARCHAR(255),
    -- Query pattern: SELECT * FROM product WHERE store_id = ?
);

-- INCORRECT: No tenant scoping
CREATE TABLE product (
    id UUID PRIMARY KEY,
    name VARCHAR(255),
    -- Risk: May return products from other tenants
);
```

### Rule 2: Automated Query Filtering

**All repositories must inject tenant context automatically:**

```java
// BaseRepository filters by store_id
public interface TenantAwareRepository<T> extends JpaRepository<T, UUID> {
    @Override
    @Query("SELECT t FROM #{#entityName} t WHERE t.store_id = :storeId")
    List<T> findAll(@Param("storeId") UUID storeId);
}

// ProductRepository auto-filters
public interface ProductRepository extends TenantAwareRepository<Product> {
    // Implicit: WHERE store_id = context.storeId
    List<Product> findByNameContaining(String name);
}

// Service layer
@Service
public class ProductService {
    public List<Product> searchProducts(String query) {
        UUID storeId = TenantContext.getCurrentStoreId(); // From X-Store-Id header
        return productRepository.findByNameContaining(query); // Auto-filtered
    }
}
```

### Rule 3: No Cross-Module Repository Access

**Module boundaries are strict:**

```java
// ✓ CORRECT: Cart service calls Payment via published interface
@Service
public class CartService {
    @Autowired
    private PaymentServiceInterface paymentService; // Published interface, not repo
    
    public void checkout(Cart cart) {
        paymentService.capturePayment(cart.getPaymentAmount());
    }
}

// ✗ INCORRECT: Direct repository cross-module access (forbidden)
@Service
public class CartService {
    @Autowired
    private PaymentRepository paymentRepo; // VIOLATION: Cross-module repo access
    
    public void checkout(Cart cart) {
        paymentRepo.save(...); // FORBIDDEN
    }
}
```

### Rule 4: DTO Projection Safety

**Raw JPA entities never cross module boundaries:**

```java
// ✓ CORRECT: API returns DTO
@RestController
public class ProductController {
    @GetMapping("/api/v1/products/{id}")
    public ProductDetailResponse getProduct(@PathVariable UUID id) {
        Product entity = productService.getProduct(id);
        return new ProductDetailResponse(entity); // DTO projection
    }
}

// ✗ INCORRECT: API returns raw entity (security risk)
@RestController
public class ProductController {
    @GetMapping("/api/v1/products/{id}")
    public Product getProduct(@PathVariable UUID id) {
        return productService.getProduct(id); // FORBIDDEN: Raw entity
    }
}
```

### Rule 5: Audit Trail for All Admin Operations

**Schema migrations and admin actions logged:**

```sql
-- Flyway tracks all migrations
-- src/main/resources/db/migration/V016__*.sql

-- Saga executions tracked
INSERT INTO workflow_execution (id, store_id, saga_type, status, steps_completed)
VALUES (uuid-gen, store-id, 'ORDER_PAYMENT_CAPTURE', 'IN_PROGRESS', 1);

-- Admin actions logged
INSERT INTO admin_audit_log (id, store_id, admin_id, action, entity_type, entity_id)
VALUES (uuid-gen, store-id, admin-uuid, 'UPDATE', 'PRODUCT', product-id);
```

---

## 4. Integration Points & Dependencies

**Affected Modules:**
- `modules.storeconfig`: Manages store, sales_channel, region, currency entities
- `modules.iam`: Manages user, auth_identity, account_holder, api_key, rbac_role
- `modules.gateway`: API Gateway implementation (CORS, auth, context injection)
- `modules.catalog`: Product queries filtered by store_id
- `modules.cart`: Cart queries filtered by store_id + sales_channel_id
- `modules.oms`: Order queries filtered by store_id
- `modules.customer`: Customer queries filtered by store_id
- `modules.payment`: Transaction queries filtered by store_id
- All 9 modules: Apply tenant filtering consistently

**New Entities (Already in E01/E02/E03):**
- `Store`, `SalesChannel`, `PublishableApiKeySalesChannel`, `Region`, `TaxRegion`
- `AccountHolder`, `User`, `AuthIdentity`, `UserRbacRole`, `ApiKey`

**Database Migration:**
- V001–V009: All foundational tables include store_id or sales_channel_id scoping columns

---

## 5. Acceptance Criteria (8 Groups)

### Group 1: Store & Sales Channel Configuration (AC 1.1–1.4)
- [ ] AC-1.1: Store entity created with default currency and locale
- [ ] AC-1.2: Sales channels created per store (web, mobile, POS)
- [ ] AC-1.3: Each sales channel has unique channel_type
- [ ] AC-1.4: Sales channel status (ACTIVE/SUSPENDED) enforced at query time

### Group 2: API Gateway Authentication (AC 2.1–2.4)
- [ ] AC-2.1: Publishable API keys validated; sales_channel_id extracted
- [ ] AC-2.2: Secret API keys validated; no sales_channel restriction
- [ ] AC-2.3: JWT tokens validated; account_holder_id extracted
- [ ] AC-2.4: Invalid/expired keys rejected (401 Unauthorized)

### Group 3: Tenant Context Injection (AC 3.1–3.3)
- [ ] AC-3.1: X-Store-Id header injected from key/token
- [ ] AC-3.2: X-Sales-Channel-Id header injected from publishable key
- [ ] AC-3.3: Downstream services receive injected headers

### Group 4: Query Filtering & Data Isolation (AC 4.1–4.4)
- [ ] AC-4.1: All queries automatically filtered by store_id WHERE clause
- [ ] AC-4.2: Cross-store queries rejected (return empty result)
- [ ] AC-4.3: No raw entities returned across Gateway boundary
- [ ] AC-4.4: Audit trail logged for admin mutations

### Group 5: RBAC & Authorization (AC 5.1–5.3)
- [ ] AC-5.1: Publishable key restricted to GET/POST on /products, /carts
- [ ] AC-5.2: Admin role allowed full CRUD on /admin/* paths
- [ ] AC-5.3: Cross-role access rejected (403 Forbidden)

### Group 6: Account Holder Bridge Pattern (AC 6.1–6.3)
- [ ] AC-6.1: User registration creates account_holder in IAM
- [ ] AC-6.2: Customer profile links to account_holder via FK
- [ ] AC-6.3: Same account_holder can hold customer + admin roles

### Group 7: Module Boundaries (AC 7.1–7.2)
- [ ] AC-7.1: No direct cross-module repository access
- [ ] AC-7.2: Inter-module communication via published interfaces only

### Group 8: Rate Limiting (AC 8.1–8.2)
- [ ] AC-8.1: Publishable key: 100 req/min quota enforced
- [ ] AC-8.2: Secret key: 10,000 req/min quota enforced

---

## 6. Risks & Mitigations

| Risk | Severity | Mitigation |
|---|---|---|
| Cross-tenant data leak via missing WHERE clause | CRITICAL | Mandatory store_id scoping; base repository filtering; code review |
| Unvalidated tenant context injection | CRITICAL | API Gateway validation; JWT signature verification; secret key rotation |
| Direct repository access across modules | HIGH | Compile-time module dependencies validation; code review; automated tests |
| Invalid cross-module DTOs | HIGH | DTO mappers; field filtering; never return raw entities |
| Query performance degradation (store_id index missing) | HIGH | Mandatory indexes on all scoping columns; query optimization testing |
| Concurrent multi-tenant mutations (race conditions) | MEDIUM | Optimistic locking (version fields) + pessimistic locking (FOR UPDATE) |
| API key compromise | HIGH | Secret key rotation; rate limiting; audit logging |
| Missing audit trail | MEDIUM | Mandatory admin_audit_log insertion; workflow_execution tracking |

---

## 7. Key Design Decisions

### Decision 1: Logical Multi-Tenancy Over Database Per Tenant
**Rationale:** Simplifies deployment, reduces operational overhead, enables efficient resource sharing.
**Alternative Rejected:** Separate databases per tenant (expensive scaling, migration complexity).

### Decision 2: Account Holder Bridge Pattern Over Duplicated Identities
**Rationale:** Single source of truth for credentials; seamless multi-role transitions.
**Alternative Rejected:** Separate user records per role (credential sync risk, complex onboarding).

### Decision 3: Context Injection at Gateway Boundary
**Rationale:** Centralized enforcement; prevents missed tenant filtering.
**Alternative Rejected:** Manual context passing in each service (error-prone, maintenance burden).

### Decision 4: Mandatory store_id on All Tenant-Owned Tables
**Rationale:** Prevents accidental cross-tenant queries; simplifies testing.
**Alternative Rejected:** Optional store_id with NULL handling (risk of queries returning wrong tenant data).

### Decision 5: Published Service Interfaces for Inter-Module Communication
**Rationale:** Clear boundaries; easy to mock in tests; supports future service separation.
**Alternative Rejected:** Direct repository cross-module access (violates DDD principles, tight coupling).

---

## 8. References

- **Related ADRs:** [ADR-002: IAM Module](./002-E02-IAM-Module-Architecture.md), [ADR-003: Customer Management](./003-E03-Customer-Management-Module-Architecture.md), Foundation (E01; no ADR recorded)
- **Input Spec:** `.rules/input/01-05_URD_Multi-Tenant Architecture.md` (217 lines, now archived)
- **Epic Briefs:** E01 (Foundation), E02 (IAM), E03 (Store Config), E10 (API Gateway)

---

## 9. Approval & Sign-Off

| Role | Review | Date | Notes |
|------|--------|------|-------|
| Architecture | ✅ APPROVED | 2026-11-10 | Core multi-tenancy model approved; consistent with E01–E03 implementation |
| Security Lead | ✅ APPROVED | 2026-11-10 | API Gateway pipeline, RBAC matrix approved; credential handling secure |
| Infrastructure | ✅ APPROVED | 2026-11-10 | Single PostgreSQL schema with context filtering; scalable to 1000+ tenants |

**Status:** ✅ **APPROVED** — Multi-tenancy architecture is foundational and already integrated into E01–E03 implementations. This ADR formalizes the specification for governance and future reference.

---

## 10. Implementation Status

**Current Status:** ✅ **IMPLEMENTED** (E01–E03 complete)

**Implemented Components:**
- ✅ Store and sales_channel entities (E03)
- ✅ Account holder bridge pattern (E02)
- ✅ RBAC role structure (E02)
- ✅ API Gateway tenant context resolution (E10, partial)

**Remaining Work:**
- ⏳ Complete API Gateway rate limiting (Redis-backed)
- ⏳ Audit trail logging framework (admin_audit_log table + triggers)
- ⏳ Saga execution tracking (workflow_execution table)
- ⏳ Comprehensive integration tests (multi-tenant scenarios)

---

**ADR-025 formalizes multi-tenancy governance for the platform. All modules must conform to rules defined in this ADR.**
