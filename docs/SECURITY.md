# SecureCode Lab — Security Controls, Mitigations & Deployment Limitations

This document describes the defensive architecture and security controls implemented in SecureCode Lab, their threat models, test verification, and operational limitations.

> [!WARNING]
> SecureCode Lab is an educational application security project designed to demonstrate defensive programming patterns and test methodologies. It is **not** penetration-tested, production-certified, or guaranteed to be immune from all attack vectors.

---

## 1. Password Security & Encoding Policy

### Threat Addressed
- **BCrypt Silent Physical Truncation (CWE-521):** The native BCrypt algorithm processes only the first 72 bytes of an input key; any trailing bytes (from byte 73 onwards) are silently ignored. Without defensive validation, an attacker could supply a 100-byte passphrase where changes beyond byte 72 have no effect on the resulting hash.
- **Weak Passwords & Identity Reuse:** Passwords matching the username or with inadequate character length increase vulnerability to dictionary attacks.
- **Credential Reflection (CWE-532):** Echoing submitted passwords back in HTML forms or log files on validation error.

### Implementation
- `PasswordPolicyService`:
  - `validateRegistrationPolicy(username, password, confirmPassword)`: Validates that confirmation matches, rejects passwords matching username (case-insensitively), and enforces UTF-8 byte boundary.
  - `validateByteLength(password)`: Converts password to UTF-8 byte array (`getBytes(StandardCharsets.UTF_8)`) and rejects strings exceeding 72 bytes prior to encoding.
- `RegistrationController.prepareErrorView`:
  - Explicitly nullifies `password` and `confirmPassword` from the model DTO and removes rejected field error values from Spring's `BindingResult`.

### Relevant Tests
- `PasswordPolicyServiceTests` (12 unit tests): Verifies 71, 72, 73, and 80 byte inputs, multi-byte UTF-8 umlauts, confirmation mismatch, and username disparity.
- `RegistrationIntegrationTests` (Password Byte Boundary Tests): HTTP integration tests confirming that 72-byte passwords succeed, while 73-byte and 80-byte passwords receive HTTP 200 with field error message `"Password exceeds maximum allowed size of 72 UTF-8 bytes ..."`.

### What the Tests Establish
- The 72-byte check executes *before* `passwordEncoder.encode()` is called.
- Exactly 72 UTF-8 bytes are accepted; 73 UTF-8 bytes are rejected.
- Multi-byte characters (e.g. 2-byte German umlauts) are measured in raw UTF-8 bytes, not UTF-16 character count.

### Remaining Limitations
- Passwords are not evaluated against external HaveIBeenPwned breached-password databases to maintain strict offline isolation.
- Hardware-level side-channel timing analysis of BCrypt execution was not physically measured.

---

## 2. Authentication & Authorization Controls

### Threat Addressed
- **Username Enumeration (CWE-204 / CWE-200):** Disparate error messages or response codes distinguishing between "user does not exist" and "wrong password".
- **Privilege Escalation & URL Traversal (CWE-285):** Unprivileged users accessing administrative functions (`/admin/**`) via direct URL manipulation or HTTP verb tampering.

### Implementation
- `SecurityConfiguration`:
  - Enforces `.requestMatchers("/admin", "/admin/**").hasRole("ADMIN")`.
  - Configures `DaoAuthenticationProvider` with default `hideUserNotFoundExceptions = true`, converting `UsernameNotFoundException` to `BadCredentialsException`.
- `DatabaseUserDetailsService`:
  - Retrieves credentials and account status (`isEnabled()`) from `app_users`.

### Relevant Tests
- `DatabaseAuthenticationTests`: Verifies valid login, bad password, non-existent user, and disabled account across Form Login and HTTP Basic.
- `RbacAuthorizationTests`: Verifies simulated `@WithMockUser` and real database user access across role boundaries.
- `DeploymentSecurityHardeningTests` (Tests 5–6): Confirms identical 302 redirects to `/login?error` and identical 401 challenge headers between non-existent and wrong-password attempts.

### What the Tests Establish
- Both Form Login and HTTP Basic return equivalent error responses for missing users and invalid passwords.
- Standard users (`ROLE_USER`) receive HTTP 403 Forbidden on all `/admin/**` subpaths across all HTTP methods.

### Remaining Limitations
- Microsecond timing variances between database lookup failures and full BCrypt hashing are mitigated by Spring Security's fake password check, but have not been evaluated with precision oscilloscope hardware.

---

## 3. Cross-Site Request Forgery (CSRF)

### Threat Addressed
- **State-Changing Action Forgery (CWE-352):** Malicious third-party sites inducing an authenticated user's browser to execute unauthorized state changes (`POST /logout`, `POST /register`, `POST /login`).

### Implementation
- Spring Security's standard `CsrfFilter` with `HttpSessionCsrfTokenRepository`.
- Supports form parameter `_csrf` and HTTP header `X-CSRF-TOKEN`.

### Relevant Tests
- `SessionAndBrowserSecurityTests` (Tests 1–3): Verifies that POST requests without CSRF or with invalid CSRF tokens to `/login`, `/logout`, and `/register` receive HTTP 403 Forbidden.
- `SecurityBoundaryIntegrationTests`: Verifies header-based CSRF and cross-session CSRF token rejection.

### What the Tests Establish
- State-changing HTTP endpoints require a valid synchronizer token tied to the current HTTP session.
- CSRF tokens harvested from one session cannot be replayed in another session.

### Remaining Limitations
- Synchronizer tokens are stored in the server-side `HttpSession`. In stateless REST APIs, alternative token architectures (such as Signed Double-Submit Cookies) would be required.

---

## 4. Session Fixation & Logout Invalidation

### Threat Addressed
- **Session Fixation (CWE-384):** An attacker pre-allocates a session ID, tricks the victim into authenticating with it, and retains access to the authenticated session.
- **Improper Session Termination (CWE-613):** Orphaned sessions or lingering cookies allowing reuse after logout.

### Implementation
- `SecurityConfiguration`:
  - `.sessionFixation(sf -> sf.changeSessionId())`: Changes session identifier upon authentication while preserving pre-login attributes.
  - `.logout(logout -> logout.logoutUrl("/logout").logoutSuccessUrl("/login?logout").invalidateHttpSession(true).clearAuthentication(true).deleteCookies("JSESSIONID"))`: Terminates server-side session, clears security context, and issues an expired `Set-Cookie` header.

### Relevant Tests
- `SessionAndBrowserSecurityTests` (Tests 4–5): Verifies session ID changes after authentication and session attributes are retained; verifies session invalidation on logout.
- `SecurityBoundaryIntegrationTests` (Post-Logout Session Reuse): Verifies that an invalidated session cannot access protected resources.
- `DeploymentSecurityHardeningTests` (Test 10): Verifies that `POST /logout` emits `Set-Cookie: JSESSIONID=; Max-Age=0`.

### What the Tests Establish
- Session IDs rotate on login; previous session IDs become invalid.
- After logout, the server session is destroyed, and the client cookie is instructed to expire.

### Remaining Limitations
- The server relies on the client browser honoring the `Set-Cookie` deletion header. A compromised client machine with session history could retain the old session ID locally, though the server rejects it.

---

## 5. Security Headers & Cookie Flags

### Threat Addressed
- **Clickjacking (CWE-1021):** Embedding application pages in malicious iframes.
- **MIME Confusion (CWE-430):** Browsers sniffing responses and executing HTML/scripts masquerading as other MIME types.
- **Cross-Site Scripting (XSS / CWE-79):** Injecting malicious external scripts or styles.
- **Sensitive Data Caching (CWE-524):** Caching protected responses in shared proxies or browser disk caches.

### Implementation
- `SecurityConfiguration.java`:
  - `Content-Security-Policy`: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`
  - `Referrer-Policy`: `strict-origin-when-cross-origin`
- Spring Security defaults:
  - `X-Frame-Options: DENY`
  - `X-Content-Type-Options: nosniff`
  - `Cache-Control: no-cache, no-store, max-age=0, must-revalidate`
- `application.properties` and `application-prod.properties`:
  - `server.servlet.session.cookie.http-only=true`
  - `server.servlet.session.cookie.same-site=lax`
  - `server.servlet.session.cookie.secure=true` (in production profile)

### Relevant Tests
- `SessionAndBrowserSecurityTests` (Tests 8–16): Verifies CSP, Referrer-Policy, XFO, XCTO, Cache-Control, HSTS over HTTPS, and cookie flag resolution across dev and prod profiles.

### What the Tests Establish
- Security response headers are present on public and authenticated HTTP responses.
- Session cookies are protected from JavaScript access and cross-site form POST leakage.

### Remaining Limitations
- Modern browsers enforce CSP and cookie attributes; legacy browsers with incomplete RFC support may not honor all directives.
- `style-src 'unsafe-inline'` is permitted to support Thymeleaf inline validation styling (`color:red;`).

---

## 6. Login & Registration Rate Limiting

### Threat Addressed
- **Credential Stuffing & Brute-Force Attacks (CWE-307):** Automated password guessing against `/login`.
- **Registration Flooding & Account DoS (CWE-770):** Exhausting database storage or CPU via mass account creation.
- **Thread & Memory Saturation:** Flooding login endpoints with concurrent requests to exhaust server threads.

### Implementation
- `RateLimiterService` & `RateLimitingFilter`:
  - Sliding-window failure tracking: 5 failed logins per 60s per IP (6th blocked with HTTP 429).
  - Registration limit: 3 registration submissions per 60s per IP (4th blocked with HTTP 429).
  - Concurrent in-flight permits: Max 5 permits; admission rule: `inFlight < (5 - unexpiredFailures)`.
  - Memory bounds: Maximum 10,000 distinct IPs in memory; double-checked locking under `capacityLock`.
  - Dynamic ceiling `Retry-After` calculation.

### Relevant Tests
- `RateLimitingIntegrationTests` (25 tests): Form login limits, HTTP Basic limits, Retry-After header, sliding window expiration, registration pre-validation throttling, in-flight saturation, capacity boundary under 32 concurrent threads (12,500 requests), eviction immunity for active leases, and loopback non-exemption.
- Test 25: HTTP-level capacity exhaustion returning HTTP 429 with `Retry-After: 5`.

### What the Tests Establish
- Rate limiting executes before downstream authentication and registration processing.
- IP entries cannot exceed 10,000; trackers with active requests are never evicted prematurely.

### Remaining Limitations
- **Single-Node In-Memory Limitation:** Rate limiting is tracked in local JVM memory. In a multi-instance horizontally scaled deployment behind a load balancer, rate limits are per-instance unless replaced by a shared distributed store (such as Redis).
- Distributed botnets rotating thousands of distinct client IP addresses can still attempt distributed credential stuffing.

---

## 7. Security Audit Logging & Log Injection Defense

### Threat Addressed
- **Log Injection / Delimiter Forging (CWE-117):** Attackers injecting newline characters (`\r\n`) into usernames or URLs to forge fake log entries or split logs.
- **Credential Leakage in Logs (CWE-532):** Accidental logging of cleartext passwords or password hashes.

### Implementation
- `SecurityAuditService.sanitize()`:
  - Replaces all CRLF (`\r`, `\n`), tabs (`\t`), and control characters (`\p{Cntrl}`) with underscores (`_`).
  - Truncates strings exceeding 50 characters before escaping.
  - Escapes backslashes (`\\`) and double quotes (`\"`).
- Emits structured key-value events to `org.securecode.lab.audit.SecurityAuditLogger`.

### Relevant Tests
- `SecurityAuditLoggingTests` (14 tests): Verifies authentication, registration, and authorization audit events, unit test of `sanitize()`, integration test of CRLF injection producing a single sanitized log line, and assertion that no passwords or hashes appear in the audit stream (`SecurityAuditService` defines 9 total audit methods, including rate-limit events covered in `RateLimitingIntegrationTests`).

### What the Tests Establish
- Newlines in usernames cannot create second log entries.
- Passwords are never passed to the audit logger.

### Remaining Limitations
- Log shipping to centralized SIEM systems (e.g. Splunk, Elasticsearch) is an operational infrastructure responsibility.

---

## 8. Production Error Handling & Information Disclosure

### Threat Addressed
- **Technical Information Disclosure (CWE-209 / CWE-200):** Stack traces, internal exception class names, and database syntax leaking through error pages.

### Implementation
- `application.properties` and `application-prod.properties`:
  - `server.error.include-stacktrace=never`
  - `server.error.include-message=never`
  - `server.error.include-binding-errors=never`
  - `server.error.include-exception=false`
- `templates/error.html`: Branded HTML5 template displaying generic status information.

### Relevant Tests
- `DeploymentSecurityHardeningTests` (Tests 1–4): Verifies that requesting `/error` with simulated 500 status and exceptions renders `templates/error.html` with zero stack traces and zero Java class names; verifies property loader values across dev and prod profiles.

### What the Tests Establish
- Production error responses suppress internal technical details and stack frames.

### Remaining Limitations
- Unhandled low-level container crashes before reaching Spring's `BasicErrorController` fall back to Tomcat's default container error pages.

---

## 9. Reverse-Proxy Trust Configuration

### Threat Addressed
- **IP Spoofing & Rate Limiter Bypass (CWE-290 / CWE-345):** External clients injecting forged `X-Forwarded-For` headers to masquerade as other IPs or bypass rate limits.

### Implementation
- `application-prod.properties`:
  - `server.forward-headers-strategy=native`
  - `server.tomcat.remoteip.remote-ip-header=X-Forwarded-For`
  - `server.tomcat.remoteip.protocol-header=X-Forwarded-Proto`
  - `server.tomcat.remoteip.internal-proxies=${FORWARDED_INTERNAL_PROXIES:127\\.0\\.0\\.1|::1}`

### Relevant Tests
- `DeploymentSecurityHardeningTests` (Tests 7–9): Verifies native valve configuration, narrow loopback default, regex override via environment variable, and that direct connections ignore spoofed `X-Forwarded-For` headers.

### What the Tests Establish
- Forwarded headers are only processed when the immediate connecting socket matches the trusted proxy regular expression.

### Remaining Limitations
- **Operational Requirement:** The deployment environment must supply the exact trusted proxy IP regular expression via `FORWARDED_INTERNAL_PROXIES` (e.g., `10\\.0\\.1\\.\\d{1,3}`).
- Physical packet flow through external cloud load balancers was not tested in this development environment.
- TLS termination is expected to be provided by the upstream proxy or load balancer.

---

## 10. Summary of Architectural Assumptions

| Area | Verified in Automated Tests | Operational Assumption / Deployment Requirement |
|---|---|---|
| **Database** | In-memory H2 in PostgreSQL compatibility mode | Real PostgreSQL 15+ cluster connection pooling and physical lock contention |
| **Reverse Proxy** | Tomcat RemoteIpValve property resolution and direct socket spoofing defense | Physical reverse proxy (NGINX/ALB) and correct `FORWARDED_INTERNAL_PROXIES` regex |
| **TLS / SSL** | HSTS response header and cookie `Secure` flag resolution | Upstream reverse proxy handles physical HTTPS termination and certificate management |
| **Rate Limiter** | JVM in-memory concurrent map under 10,000 IP entries | Single-instance limitation; distributed cache (e.g., Redis) required for horizontal scaling |
| **Auditing** | Logback in-memory stream sanitization and credential isolation | Log aggregation, SIEM ingestion, and storage retention policies |
