# SecureCode Lab — Automated Testing & Regression Verification Guide

This document details the automated test suite of SecureCode Lab, test class responsibilities, key security regression scenarios, execution commands, and verified results.

---

## 1. Latest Verified Test Execution Results

The automated test suite was verified cleanly using:

```powershell
.\gradlew.bat clean test
```

Command outcome:

```text
BUILD SUCCESSFUL
6 actionable tasks: 6 executed
```

Verified metrics from the generated XML reports in `build/test-results/test/`:

| Metric | Result |
|---|---:|
| XML test report files | 50 |
| Total tests | 155 |
| Passed | 155 |
| Failures | 0 |
| Errors | 0 |
| Skipped | 0 |
| Pass rate | 100% |

> [!NOTE]
> **Test Database Environment:**
> Standard tests execute against an isolated in-memory **H2 Database running in PostgreSQL compatibility mode** (`MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH;DB_CLOSE_DELAY=-1`). `DevelopmentPersistenceTests` uses a temporary `@TempDir` H2 file to verify dev-profile restart persistence.
> The test suite was **not** executed against a real, physical PostgreSQL server.

---

## 2. Test Suite Organization & Breakdown

The test suite consists of 14 test classes in `src/test/java/org/securecode/lab/`:

| Test Class | Category / Focus | Test Count | Status |
|---|---|---|---|
| [`RateLimitingIntegrationTests`](../src/test/java/org/securecode/lab/ratelimit/RateLimitingIntegrationTests.java) | Login & registration sliding-window rate limiting, permit gates, capacity bounds, HTTP saturation | 25 | PASS |
| [`SecurityBoundaryIntegrationTests`](../src/test/java/org/securecode/lab/security/SecurityBoundaryIntegrationTests.java) | Administrative URL subpaths, HTTP method tampering, post-logout reuse, cross-session CSRF | 21 | PASS |
| [`RegistrationIntegrationTests`](../src/test/java/org/securecode/lab/registration/RegistrationIntegrationTests.java) | DTO validation, mass assignment, password wiping, and 71/72/73/80 UTF-8 byte boundary tests | 19 | PASS |
| [`SessionAndBrowserSecurityTests`](../src/test/java/org/securecode/lab/security/SessionAndBrowserSecurityTests.java) | CSRF protection, session fixation rotation (`changeSessionId`), logout, CSP, Referrer, HSTS, cookie flags | 18 | PASS |
| [`SecurityAuditLoggingTests`](../src/test/java/org/securecode/lab/audit/SecurityAuditLoggingTests.java) | Auth/registration/RBAC audit events, CRLF/delimiter injection defense, quote escaping, zero credential leakage | 14 | PASS |
| [`PasswordPolicyServiceTests`](../src/test/java/org/securecode/lab/service/PasswordPolicyServiceTests.java) | Unit validation of BCrypt UTF-8 byte lengths (71, 72, 73, 80 bytes), umlauts, mismatch, disparity | 12 | PASS |
| [`DeploymentSecurityHardeningTests`](../src/test/java/org/securecode/lab/security/DeploymentSecurityHardeningTests.java) | Error suppression, branded `error.html`, auth failure equivalence, proxy config, logout cookie deletion | 11 | PASS |
| [`DatabaseAuthenticationTests`](../src/test/java/org/securecode/lab/security/DatabaseAuthenticationTests.java) | Form login and HTTP Basic against persistent database accounts, disabled account handling | 5 | PASS |
| [`RbacAuthorizationTests`](../src/test/java/org/securecode/lab/security/RbacAuthorizationTests.java) | Role-based access control (`ROLE_USER` vs `ROLE_ADMIN`), unauthenticated challenges, method tampering | 9 | PASS |
| [`SecurityExploitValidationTests`](../src/test/java/org/securecode/lab/security/SecurityExploitValidationTests.java) | SQL injection probes, XSS view escaping, HTTP Parameter Pollution (HPP), username casing | 7 | PASS |
| [`UserRepositoryTests`](../src/test/java/org/securecode/lab/repository/UserRepositoryTests.java) | Spring Data JPA persistence, unique constraints, duplicate rejection | 4 | PASS |
| [`FlywayMigrationTests`](../src/test/java/org/securecode/lab/migration/FlywayMigrationTests.java) | Flyway migration validation against schema entity definition | 2 | PASS |
| [`DevelopmentPersistenceTests`](../src/test/java/org/securecode/lab/bootstrap/DevelopmentPersistenceTests.java) | Persistent file-based dev H2 config and registered user login across restart | 2 | PASS |
| [`SecureCodeLabApplicationTests`](../src/test/java/org/securecode/lab/SecureCodeLabApplicationTests.java) | Application bootstrap, content negotiation, development seed runner profile exclusion, basic auth | 6 | PASS |
| **Total Test Count** | | **155** | **100% PASS** |

---

## 3. How to Run the Tests

### Full Test Suite Execution
To run all 155 tests:

**Linux / macOS:**
```bash
./gradlew test
```

**Windows (PowerShell):**
```powershell
.\gradlew.bat test
```

### Clean Re-execution (Bypassing Gradle Cache)
To perform a clean compile and full test execution without using cached test outputs:

```powershell
.\gradlew.bat clean test
```

You can also force re-execution of test tasks with:

```powershell
.\gradlew.bat test --rerun-tasks
```

### Running Specific Test Classes
You can execute isolated test classes by specifying their fully qualified class names:

```powershell
# Run Rate Limiting Integration Tests (25 tests)
.\gradlew.bat test --tests "org.securecode.lab.ratelimit.RateLimitingIntegrationTests"

# Run Password Policy Service Unit Tests (12 tests)
.\gradlew.bat test --tests "org.securecode.lab.service.PasswordPolicyServiceTests"

# Run Deployment Security Hardening Tests (11 tests)
.\gradlew.bat test --tests "org.securecode.lab.security.DeploymentSecurityHardeningTests"

# Run Security Audit Logging Tests (14 tests)
.\gradlew.bat test --tests "org.securecode.lab.audit.SecurityAuditLoggingTests"

# Run Session & Browser Security Tests (18 tests)
.\gradlew.bat test --tests "org.securecode.lab.security.SessionAndBrowserSecurityTests"
```

### Test Report Locations & Inspection
Gradle generates automated test reports in the following directories after test execution:

- **XML Test Reports (JUnit format):** `build/test-results/test/` (`TEST-*.xml`)
- **HTML Summary Report:** `build/reports/tests/test/index.html`

To inspect the XML test results from PowerShell, summarize the `<testsuite>` attributes (`tests`, `failures`, `errors`, `skipped`) across all `TEST-*.xml` files in `build/test-results/test/`:

```powershell
Get-ChildItem .\build\test-results\test\TEST-*.xml | ForEach-Object {
    $xml = [xml](Get-Content $_.FullName)
    $s = $xml.testsuite
    [PSCustomObject]@{
        Suite    = $s.name
        Tests    = [int]$s.tests
        Failures = [int]$s.failures
        Errors   = [int]$s.errors
        Skipped  = [int]$s.skipped
    }
} | Format-Table -AutoSize
```

*(Note: Parent test classes containing JUnit 5 `@Nested` groups produce an outer `TEST-*.xml` file with `tests="0"` while each `@Nested` inner class emits its own XML file with the executed test counts.)*

---

## 4. Key Security Regression Scenarios Tested

### A. Password Byte Boundary & Truncation (CWE-521)
- **71 Bytes:** Accepted and successfully encoded.
- **72 Bytes:** Exactly 72 UTF-8 bytes accepted and encoded.
- **73 Bytes:** Rejected with `PasswordPolicyException` *before* encoding.
- **80 Bytes:** Rejected with `PasswordPolicyException` *before* encoding.
- **Multi-Byte UTF-8:** Evaluates German umlauts (`ä`, `ö`, `ü`) as 2 bytes each, ensuring correct byte calculation rather than character counting.

### B. Sliding-Window Rate Limiting & Concurrency (CWE-307 / CWE-770)
- **Form Login Abuse:** 5 failed logins within 60 seconds are allowed; 6th attempt is blocked with HTTP 429 and returns dynamic `Retry-After`.
- **HTTP Basic Abuse:** 5 failed basic auth attempts allowed; 6th attempt is blocked with HTTP 429.
- **Registration Flooding:** 3 registration submissions allowed per 60 seconds; 4th is blocked before Bean Validation or BCrypt.
- **In-Flight Saturation:** Rejects concurrent attempts beyond permitted slots with HTTP 429 (`Retry-After: 2`).
- **Concurrent Capacity Flooding:** 32 concurrent threads submitting 12,500 distinct IPs verify that the memory tracker never exceeds 10,000 entries.
- **HTTP Capacity Saturation:** HTTP `POST /login` from a new IP returns HTTP 429 with `Retry-After: 5` and a capacity saturation message when all 10,000 tracker entries are occupied.

### C. Authentication Failure Equivalence (CWE-204)
- Form login with a non-existent username and valid username with wrong password both produce identical 302 redirects to `/login?error`.
- HTTP Basic with a non-existent username and valid username with wrong password both return identical 401 Unauthorized with `WWW-Authenticate: Basic realm="Realm"`.

### D. Reverse Proxy Trust & Header Spoofing (CWE-290)
- Untrusted direct connections providing `X-Forwarded-For: 203.0.113.199` do not alter the socket `remoteAddr`, preventing rate-limiting evasion.
- Production configuration confirms `server.forward-headers-strategy=native` with narrow loopback default (`127\\.0\\.0\\.1|::1`) and operator-controlled regex override.

### E. Session Fixation & Logout Invalidation (CWE-384 / CWE-613)
- Session ID rotates on authentication via `changeSessionId()`. Pre-login session attributes are preserved.
- `POST /logout` invalidates the server-side `HttpSession` and emits `Set-Cookie: JSESSIONID=; Max-Age=0`.
- Previously authenticated sessions cannot be reused after logout to access `/admin`.

### F. Structured Audit Logging & Injection Neutralization (CWE-117 / CWE-532)
- Carriage returns (`\r`) and newlines (`\n`) injected into login usernames are replaced with underscores (`_`), preventing log splitting and fake event forgery.
- Quotes are escaped, strings are truncated at 50 characters, and raw passwords or hashes never appear in any log event.
