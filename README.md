# SecureCode Lab — Application Security Testing Platform

SecureCode Lab is an application security testing, research, and learning platform built with **Java 23**, **Spring Boot 3.5.16**, and **Spring Security 6.5.11**. It demonstrates defense-in-depth engineering practices, defensive programming patterns, and automated security verification.

The platform includes database-backed authentication, role-based access control, secure registration with BCrypt UTF-8 byte boundary enforcement, bounded-memory sliding-window rate limiting, structured security audit logging with CRLF injection neutralization, session fixation defense, CSRF protection, hardened browser security headers, and an automated regression test suite of **153 passing tests**.

---

## Table of Contents

1. [Problem Statement](#1-problem-statement)
2. [Project Objectives](#2-project-objectives)
3. [Key Security Features](#3-key-security-features)
4. [Technology Stack & Build Dependencies](#4-technology-stack--build-dependencies)
5. [Architecture Overview](#5-architecture-overview)
6. [Authentication & Registration Flows](#6-authentication--registration-flows)
7. [Password Security & 72-Byte UTF-8 Boundary](#7-password-security--72-byte-utf-8-boundary)
8. [Role-Based Access Control (RBAC)](#8-role-based-access-control-rbac)
9. [Sliding-Window Rate Limiting & Concurrency Controls](#9-sliding-window-rate-limiting--concurrency-controls)
10. [Security Audit Logging & Log Injection Neutralization](#10-security-audit-logging--log-injection-neutralization)
11. [Session Hardening, Cookies & CSRF Defense](#11-session-hardening-cookies--csrf-defense)
12. [Browser Security Headers](#12-browser-security-headers)
13. [Reverse-Proxy Trust Configuration](#13-reverse-proxy-trust-configuration)
14. [Database Schema & Flyway Migrations](#14-database-schema--flyway-migrations)
15. [Project Directory Structure](#15-project-directory-structure)
16. [Prerequisites](#16-prerequisites)
17. [Local Setup & Run Commands](#17-local-setup--run-commands)
18. [Development Profile (`dev`)](#18-development-profile-dev)
19. [Production Profile Configuration (`prod`)](#19-production-profile-configuration-prod)
20. [Required Deployment Environment Variables](#20-required-deployment-environment-variables)
21. [Automated Testing Instructions](#21-automated-testing-instructions)
22. [Latest Verified Test Results](#22-latest-verified-test-results)
23. [Known Limitations](#23-known-limitations)
24. [Licensing & Provenance Attribution](#24-licensing--provenance-attribution)

---

## 1. Problem Statement

Many modern web applications implement security features superficially—relying solely on framework defaults without considering subtle edge cases, algorithm limitations, or deployment realities. Common security vulnerabilities often emerge at component boundaries:
- **BCrypt Silent Truncation:** Native BCrypt truncates passwords after 72 bytes, ignoring trailing characters without notifying the user.
- **Log Injection:** Passing unsanitized user inputs into log files allows attackers to forge log events (CWE-117).
- **Credential Stuffing & DoS:** Unthrottled authentication endpoints allow attackers to exhaust server CPU and database connections.
- **Reverse Proxy Header Spoofing:** Naively trusting `X-Forwarded-For` headers allows external attackers to bypass IP-based rate limiters.
- **Information Disclosure:** Unhandled exceptions exposing stack traces and database errors to unauthenticated clients (CWE-209).

SecureCode Lab provides a concrete, hands-on implementation addressing each of these vulnerabilities through practical code and automated regression testing.

---

## 2. Project Objectives

1. **Practical Security Implementation:** Move beyond theoretical vulnerability descriptions by implementing concrete defensive controls in Spring Boot.
2. **Defensive Programming Standards:** Neutralize input manipulation, parameter pollution, credential reflection, and log injection.
3. **Automated Verification:** Validate every security boundary, concurrency gate, and exploit scenario using automated JUnit 5 and Spring Security integration tests.
4. **Production-Ready Configuration:** Provide cleanly separated development and production profiles with zero-fallback secrets and hardened reverse-proxy handling.
5. **Clear Technical Documentation:** Provide complete architectural and operational guides understandable to beginners and defensible in technical placement interviews.

---

## 3. Key Security Features

- **Multi-Mechanism Authentication:** Form Login (`POST /login`) and HTTP Basic backed by database credentials via `DaoAuthenticationProvider` and `DatabaseUserDetailsService`.
- **Role-Based Access Control (RBAC):** Strict isolation between standard users (`ROLE_USER`) and administrators (`ROLE_ADMIN`) with wildcard subpath authorization (`/admin/**`).
- **BCrypt 72-Byte UTF-8 Boundary Defense:** Validates password byte length in UTF-8 before encoding, preventing silent physical truncation attacks (CWE-521).
- **Zero Credential Redisplay:** Passwords are never echoed in HTML responses or logs upon validation errors (CWE-532).
- **Sliding-Window Rate Limiting:** Bounded in-memory limiter enforcing 5 login failures per 60s, 3 registrations per 60s, concurrent permit gating, and uniform loopback enforcement.
- **Structured Audit Logging:** Dedicated SLF4J audit channel recording events with CRLF/delimiter injection neutralization (CWE-117).
- **Session Hardening & CSRF Protection:** Session fixation ID rotation (`changeSessionId()`), explicit logout cookie deletion (`JSESSIONID`), synchronizer token CSRF defense, and `HttpOnly`/`SameSite=Lax`/`Secure` cookies.
- **Hardened Security Headers:** Content-Security-Policy (CSP), Referrer-Policy, X-Frame-Options (`DENY`), X-Content-Type-Options (`nosniff`), Cache-Control, and HSTS.
- **Reverse Proxy Trust Boundary:** Tomcat native `RemoteIpValve` with narrow loopback default and environment-configured Java regex override.
- **Information Disclosure Suppression:** Branded `error.html` view with strict suppression of stack traces and internal exception details.

---

## 4. Technology Stack & Build Dependencies

All versions are managed via Gradle build configuration and Spring Boot dependencies:

| Component / Layer | Technology | Version | Purpose |
|---|---|:---:|---|
| **Language** | Java (OpenJDK) | `23` | Core application language (Toolchain configured) |
| **Framework** | Spring Boot | `3.5.16` | Application bootstrap, web MVC, and dependency injection |
| **Security** | Spring Security | `6.5.11` | Security filter chain, authentication, RBAC, CSRF, headers |
| **Servlet Container** | Apache Tomcat (Embedded) | `10.1.55` | Embedded web container with native `RemoteIpValve` |
| **Persistence** | Spring Data JPA / Hibernate | `6.6.53.Final` | Object-relational mapping and parameterized queries |
| **Database (Prod)** | PostgreSQL / JDBC Driver | `42.7.14` | Production relational database engine |
| **Database (Dev/Test)** | H2 Database Engine | `2.3.232` | In-memory database in PostgreSQL compatibility mode |
| **Schema Migration** | Flyway Core & PostgreSQL | `11.7.2` | Versioned relational database migrations |
| **View Template** | Thymeleaf Spring 6 | `3.1.5.RELEASE` | Server-side HTML rendering with auto-escaping |
| **Validation** | Jakarta Bean Validation / Hibernate | `8.0.3.Final` | Declarative input validation annotations |
| **Logging** | SLF4J / Logback | `1.5.34` | Structured security audit logging |
| **Testing** | JUnit 5 / Spring Security Test | `5.11.x` | Automated integration and regression testing |
| **Build Tool** | Gradle | `8.10.2` | Build automation and dependency management |

---

## 5. Architecture Overview

Every incoming HTTP request traverses a hardened Spring Security filter chain before reaching application controllers:

```
                      [ Incoming HTTP Request ]
                                  │
                                  ▼
                   [ Spring Security Filter Chain ]
  ┌───────────────────────────────┴───────────────────────────────┐
  │ 1. RateLimitingFilter (Positioned before UsernamePasswordAuth) │
  │    ├── Sliding Window Quota (5 login fails / 60s, 3 regs/60s)  │
  │    ├── In-Flight Permit Gating (Max 5 concurrent permits)     │
  │    └── Bounded Memory Tracker Map (Max 10,000 distinct IPs)    │
  │                                                               │
  │ 2. CsrfFilter (Synchronizer token check on POST/PUT/DELETE)   │
  │                                                               │
  │ 3. UsernamePasswordAuthenticationFilter (Form Login)          │
  │    └── DaoAuthenticationProvider ──► DatabaseUserDetailsService│
  │                                      └── BCrypt PasswordEncoder│
  │                                                               │
  │ 4. BasicAuthenticationFilter (HTTP Basic authentication)      │
  │                                                               │
  │ 5. HeaderWriterFilter (CSP, Referrer-Policy, XFO, nosniff)    │
  │                                                               │
  │ 6. AuthorizationFilter (RBAC: /register permitAll, /admin/**) │
  └───────────────────────────────┬───────────────────────────────┘
                                  ▼
                   [ Spring MVC DispatcherServlet ]
         ┌────────────────────────┼────────────────────────┐
         ▼                        ▼                        ▼
  [ HomeController ]     [ AdminController ]     [ RegistrationController ]
```

*For comprehensive architecture and sequence diagrams, see **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.*

---

## 6. Authentication & Registration Flows

- **Authentication:** Supported via Form Login (`POST /login`) and HTTP Basic. Authentication failures return identical responses (redirect to `/login?error` or 401 challenge) regardless of whether the username exists, preventing username enumeration (CWE-204).
- **Registration:** Handled via `RegistrationController` and `RegistrationService`. Requests bind strictly to `RegistrationForm` (DTO isolation preventing mass assignment). Privileged fields (`role`, `enabled`) are assigned exclusively by server-side logic (`ROLE_USER`, `enabled=true`).

---

## 7. Password Security & 72-Byte UTF-8 Boundary

The native BCrypt hashing algorithm processes only the first 72 bytes of a password; trailing bytes are silently ignored. SecureCode Lab's `PasswordPolicyService` enforces explicit UTF-8 byte measurement before hashing:

```java
// PasswordPolicyService.java
public void validateUtf8ByteLength(String password) {
    if (password != null) {
        byte[] bytes = password.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > 72) {
            throw new PasswordPolicyException("Password exceeds maximum length of 72 UTF-8 bytes.");
        }
    }
}
```

- Passwords between 8 and 64 characters with $\le 72$ UTF-8 bytes are accepted.
- Passwords with $> 72$ UTF-8 bytes (e.g. 73 ASCII characters or multi-byte UTF-8 sequences) are rejected *before* `passwordEncoder.encode()` is called.
- Rejected form submissions wipe raw passwords from both the form DTO and Spring `BindingResult` field errors.

---

## 8. Role-Based Access Control (RBAC)

Access boundaries are enforced across all HTTP methods:
- `/register`, `/error`: Publicly accessible (`permitAll()`).
- `/admin`, `/admin/**`: Restricted to authenticated users with `ROLE_ADMIN`.
- `/` (Home Dashboard) and all other endpoints: Requires authentication (`authenticated()`).
- Standard users (`ROLE_USER`) attempting to access administrative endpoints receive **HTTP 403 Forbidden** and trigger an `ACCESS_DENIED` audit log event.

---

## 9. Sliding-Window Rate Limiting & Concurrency Controls

The in-memory `RateLimiterService` enforces:
1. **Login Abuse:** Maximum 5 failed attempts per 60 seconds per IP. The 6th attempt is blocked with **HTTP 429 Too Many Requests** and returns a `Retry-After` header.
2. **Registration Flooding:** Maximum 3 registration submissions per 60 seconds per IP. The 4th submission is rejected before validation or BCrypt hashing.
3. **In-Flight Concurrency:** Maximum 5 concurrent authentication permits per IP (`inFlight < 5 - unexpiredFailures`).
4. **Bounded Memory:** Memory capacity capped at **10,000 distinct IP entries** to prevent heap exhaustion. Active leases protect in-flight requests from purge sweeps.
5. **Loopback Non-Exemption:** Uniform enforcement across all client IPs; `127.0.0.1` and `::1` are subject to identical rate limits.

---

## 10. Security Audit Logging & Log Injection Neutralization

Structured security events are emitted to the `org.securecode.lab.audit.SecurityAuditLogger` channel:
- **Neutralizing Log Injection (CWE-117):** Untrusted fields are passed through `SecurityAuditService.sanitize()`:
  1. Strips all CRLF (`\r`, `\n`), tabs (`\t`), and control characters (`\p{Cntrl}`).
  2. Truncates strings exceeding 50 characters before escaping.
  3. Escapes backslashes (`\\`) and double quotes (`\"`).
- **Zero Credential Exposure (CWE-532):** Passwords and password hashes never appear in any audit log.
- **Event Types Recorded:** `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `REGISTRATION_SUCCESS`, `REGISTRATION_FAILURE`, `ACCESS_DENIED`, `ADMIN_CONSOLE_ACCESS`, `LOGIN_THROTTLED`, `REGISTRATION_THROTTLED`, and `RATE_LIMITER_CAPACITY_EXHAUSTED`.

---

## 11. Session Hardening, Cookies & CSRF Defense

- **CSRF Defense:** Synchronizer token pattern enforced on all state-changing endpoints (`/login`, `/logout`, `/register`) via form parameter `_csrf` or header `X-CSRF-TOKEN`. Cross-session tokens are rejected with HTTP 403 Forbidden.
- **Session Fixation Defense:** Form login executes `changeSessionId()` upon authentication, issuing a new session identifier while preserving pre-login attributes.
- **Session Termination on Logout:** `POST /logout` invalidates the server session, clears the security context, and deletes the client session cookie (`Set-Cookie: JSESSIONID=; Max-Age=0`).
- **Cookie Attributes:** Configured with `HttpOnly=true` (mitigates XSS cookie theft), `SameSite=Lax` (mitigates cross-site form POST CSRF), and `Secure=true` in production (enforces HTTPS transmission).

---

## 12. Browser Security Headers

Every HTTP response includes hardened security headers:

```http
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'
Referrer-Policy: strict-origin-when-cross-origin
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Strict-Transport-Security: max-age=31536000 ; includeSubDomains
Cache-Control: no-cache, no-store, max-age=0, must-revalidate
Pragma: no-cache
Expires: 0
```

---

## 13. Reverse-Proxy Trust Configuration

In production deployments behind load balancers or reverse proxies, client IP addresses must be retrieved from `X-Forwarded-For` without permitting untrusted clients to spoof their IP:
- Configured with `server.forward-headers-strategy=native` using Tomcat's native `RemoteIpValve`.
- **Narrow Trust Boundary:** Internal proxies default strictly to loopback (`127\\.0\\.0\\.1|::1`).
- **Deployment Requirement:** If deployed behind a cloud load balancer (e.g. AWS ALB, GCP Load Balancing), the deployment infrastructure must supply a scoped Java regular expression via `FORWARDED_INTERNAL_PROXIES`.
- Direct connections from untrusted IP addresses providing forged `X-Forwarded-For` headers are ignored; Tomcat preserves the true socket remote address.

---

## 14. Database Schema & Flyway Migrations

The database schema is managed via Flyway in [`V1__create_users_table.sql`](src/main/resources/db/migration/V1__create_users_table.sql):

```sql
CREATE TABLE app_users (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(50) NOT NULL CONSTRAINT uk_app_users_username UNIQUE,
    password VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
```

- **Database-Level Unique Constraint:** `uk_app_users_username` prevents duplicate accounts under concurrent registration race conditions.
- **ANSI SQL Case-Sensitivity:** Under standard PostgreSQL and H2 PostgreSQL mode, username comparisons are case-sensitive. `casinguser` and `CasingUser` exist independently.
- **Hibernate Schema Validation:** `spring.jpa.hibernate.ddl-auto=validate` guarantees the Java entity definition matches the database catalog on startup.

---

## 15. Project Directory Structure

```
SecureCode-Lab/
├── build.gradle                                  # Gradle build script & dependencies
├── settings.gradle                               # Project definition
├── gradlew / gradlew.bat                         # Gradle 8.10.2 wrapper scripts
├── gradle/wrapper/                               # Gradle wrapper JAR and properties
├── LICENSE                                       # Apache License 2.0 text
├── NOTICE                                        # Attribution and provenance notice
├── README.md                                     # Project overview and documentation
├── docs/                                         # Specialized documentation
│   ├── ARCHITECTURE.md                           # Architecture and Mermaid request flows
│   ├── SECURITY.md                               # Security controls and threat mitigations
│   ├── SETUP.md                                  # Setup and configuration guide
│   └── TESTING.md                                # Automated testing guide and results
├── src/
│   ├── main/
│   │   ├── java/org/securecode/lab/
│   │   │   ├── SecureCodeLabApplication.java     # Spring Boot application entry point
│   │   │   ├── audit/
│   │   │   │   ├── AuditAccessDeniedHandler.java # 403 Forbidden audit handler
│   │   │   │   ├── AuthenticationAuditListener.java # Auth event listener & rate limit trigger
│   │   │   │   └── SecurityAuditService.java     # Sanitized structured audit logging
│   │   │   ├── bootstrap/
│   │   │   │   └── DevelopmentDataInitializer.java # Dev-only seed runner (@Profile("dev"))
│   │   │   ├── config/
│   │   │   │   └── SecurityConfiguration.java    # Filter chain, authorization, headers, logout
│   │   │   ├── controller/
│   │   │   │   ├── AdminController.java          # Protected /admin dashboard
│   │   │   │   ├── HomeController.java           # Authenticated root landing /
│   │   │   │   └── RegistrationController.java   # Public /register form & password wiping
│   │   │   ├── dto/
│   │   │   │   └── RegistrationForm.java         # Form-backing validation DTO
│   │   │   ├── entity/
│   │   │   │   └── UserEntity.java               # JPA persistent entity (app_users)
│   │   │   ├── exception/
│   │   │   │   ├── DuplicateUsernameException.java # Friendly collision exception
│   │   │   │   └── PasswordPolicyException.java  # Password validation exception
│   │   │   ├── ratelimit/
│   │   │   │   ├── RateLimiterService.java       # Sliding window rate limiter (10k capacity, lease logic)
│   │   │   │   └── RateLimitingFilter.java       # Security filter for login & registration abuse
│   │   │   ├── repository/
│   │   │   │   └── UserRepository.java           # Spring Data JPA repository
│   │   │   └── service/
│   │   │       ├── DatabaseUserDetailsService.java # UserDetailsService database bridge
│   │   │       ├── PasswordPolicyService.java    # BCrypt 72-byte UTF-8 boundary validator
│   │   │       └── RegistrationService.java      # Registration business logic
│   │   └── resources/
│   │       ├── application.properties            # Baseline configuration
│   │       ├── application-dev.properties        # Development profile (H2, HTTP cookies)
│   │       ├── application-prod.properties       # Production profile (PostgreSQL, HTTPS cookies)
│   │       ├── db/migration/
│   │       │   └── V1__create_users_table.sql    # Flyway schema migration
│   │       └── templates/
│   │           ├── admin.html                    # Admin console view
│   │           ├── error.html                    # Branded error view
│   │           ├── index.html                    # Authenticated home view
│   │           └── register.html                 # User registration form view
│   └── test/
│       ├── java/org/securecode/lab/
│       │   ├── SecureCodeLabApplicationTests.java # Bootstrap & profile isolation (2 tests)
│       │   ├── audit/
│       │   │   └── SecurityAuditLoggingTests.java # Audit & CRLF injection defense (14 tests)
│       │   ├── migration/
│       │   │   └── FlywayMigrationTests.java     # Migration validation tests (2 tests)
│       │   ├── ratelimit/
│       │   │   └── RateLimitingIntegrationTests.java # Abuse protection & capacity tests (25 tests)
│       │   ├── registration/
│       │   │   └── RegistrationIntegrationTests.java # Validation & 72-byte boundary (19 tests)
│       │   ├── repository/
│       │   │   └── UserRepositoryTests.java       # Data layer CRUD & constraints (4 tests)
│       │   ├── security/
│       │   │   ├── DatabaseAuthenticationTests.java # Authenticated database flows (10 tests)
│       │   │   ├── DeploymentSecurityHardeningTests.java # Error suppression & proxy (11 tests)
│       │   │   ├── RbacAuthorizationTests.java    # Role-based access control tests (9 tests)
│       │   │   ├── SecurityBoundaryIntegrationTests.java # Boundaries, tampering, sessions (21 tests)
│       │   │   ├── SecurityExploitValidationTests.java # SQLi, XSS, HPP, casing tests (8 tests)
│       │   │   └── SessionAndBrowserSecurityTests.java # CSRF, sessions, HSTS, headers (16 tests)
│       │   └── service/
│       │       └── PasswordPolicyServiceTests.java # UTF-8 byte boundary unit tests (12 tests)
│       └── resources/
│           ├── application-test.properties       # Default test configuration (In-memory H2)
│           └── application-postgres-test.properties # PostgreSQL integration test configuration
```

---

## 16. Prerequisites

- **Java Development Kit (JDK):** Version 23 or higher (Eclipse Temurin, OpenJDK, or Amazon Corretto).
- **Operating System:** Linux, macOS, or Windows.
- **Database (Optional for Dev/Test):** PostgreSQL 15+ (in-memory H2 is used by default).

Verify your installed Java version:
```bash
java -version
```

---

## 17. Local Setup & Run Commands

The repository includes the Gradle wrapper. No external Gradle installation is needed.

### Clone and Verify Build
```bash
# Verify compilation and run all 153 automated tests
./gradlew test
```

---

## 18. Development Profile (`dev`)

Runs against an in-memory H2 database in PostgreSQL compatibility mode and automatically seeds a development user (`user` / `password`).

**Linux / macOS:**
```bash
./gradlew bootRun --args='--spring.profiles.active=dev'
```

**Windows (PowerShell):**
```powershell
.\gradlew.bat bootRun --args="--spring.profiles.active=dev"
```

Once started, access the application:
- **Home Dashboard:** [http://localhost:8080/](http://localhost:8080/)
- **User Registration:** [http://localhost:8080/register](http://localhost:8080/register)
- **Login Endpoint:** [http://localhost:8080/login](http://localhost:8080/login) (Credentials: `user` / `password`)
- **Admin Dashboard:** [http://localhost:8080/admin](http://localhost:8080/admin) (Requires `ROLE_ADMIN`)

---

## 19. Production Profile Configuration (`prod`)

In production mode, the application connects to a real PostgreSQL instance, enforces HTTPS session cookies, activates Tomcat's native `RemoteIpValve`, and strictly suppresses technical error details.

---

## 20. Required Deployment Environment Variables

When running with `--spring.profiles.active=prod`, the following environment variables must be supplied:

| Variable | Description | Example / Syntax |
|---|---|---|
| `SPRING_PROFILES_ACTIVE` | Active profile identifier | `prod` |
| `SPRING_DATASOURCE_URL` | PostgreSQL JDBC connection URL | `jdbc:postgresql://db.internal:5432/securecode_prod` |
| `SPRING_DATASOURCE_USERNAME` | Database username with least privilege | `app_user` |
| `SPRING_DATASOURCE_PASSWORD` | Strong database password | `[REDACTED_SECRET]` |
| `FORWARDED_INTERNAL_PROXIES` | Scoped Java regex for trusted reverse proxy IPs | `127\\.0\\.0\\.1\|::1` or deployment proxy regex |

*Note: `FORWARDED_INTERNAL_PROXIES` must be a Java regular expression matching IP addresses, not CIDR notation.*

---

## 21. Automated Testing Instructions

Execute the complete regression test suite:

**Linux / macOS:**
```bash
./gradlew test
```

**Windows (PowerShell):**
```powershell
.\gradlew.bat test
```

**Force Clean Test Re-run:**
```powershell
.\gradlew.bat test --rerun-tasks
```

**Run a Specific Test Class:**
```powershell
.\gradlew.bat test --tests "org.securecode.lab.ratelimit.RateLimitingIntegrationTests"
```

---

## 22. Latest Verified Test Results

The automated test suite was verified under **Stage 3** using Gradle with the `--rerun-tasks` flag:

- **Total Tests Executed:** **153**
- **Passed:** **153**
- **Failed:** **0**
- **Errors:** **0**
- **Skipped / Ignored:** **0**
- **Success Rate:** **100%**
- **Build Status:** `BUILD SUCCESSFUL`

*These tests were executed against an isolated in-memory H2 database in PostgreSQL compatibility mode.*

---

## 23. Known Limitations

1. **In-Memory Rate Limiting Scope:** The sliding-window rate limiter stores tracking state in local JVM heap memory. For multi-node horizontally scaled deployments, rate limiting must be backed by a distributed cache (such as Redis).
2. **H2 vs. Real PostgreSQL Testing:** Automated tests execute against in-memory H2 in PostgreSQL compatibility mode. While this verifies Flyway migrations and SQL dialect constraints, physical connection pooling and lock contention must be verified on PostgreSQL 15+.
3. **Physical Reverse Proxy Network Verification:** Tomcat's `RemoteIpValve` configuration was verified via Spring Boot property loaders and MockMvc socket simulation. Physical TCP packet inspection through external cloud load balancers was not performed in this local environment.
4. **TLS Termination Offloading:** TLS certificates and HTTPS termination are expected to be handled by the upstream reverse proxy or load balancer.
5. **Side-Channel Timing Analysis:** While BCrypt hashing on non-existent users is normalized by Spring Security's fake password verification, physical nanosecond-level side-channel timing analysis was not performed.

---

## 24. Licensing & Provenance Attribution

SecureCode Lab is open-source software distributed under the terms of the **[Apache License, Version 2.0](LICENSE)** (`Apache-2.0`).

### Provenance & Attribution
During initial development, SecureCode Lab referenced architectural patterns from the official Spring Security Samples repository:
- **Upstream Repository:** [spring-projects/spring-security-samples](https://github.com/spring-projects/spring-security-samples)
- **Reference Sample:** `servlet/spring-boot/java/hello-security-explicit`
- **Original Copyright:** Copyright &copy; 2002–2024 the original author or authors. Licensed under the Apache License, Version 2.0.

All starter components initially informed by this starter sample were independently reimplemented to meet SecureCode Lab's own functional and security requirements:
- `src/main/java/org/securecode/lab/config/SecurityConfiguration.java`
- `src/main/java/org/securecode/lab/controller/HomeController.java`
- `src/main/resources/templates/index.html`
- `src/test/java/org/securecode/lab/SecureCodeLabApplicationTests.java`

The final source review identified no retained upstream application code or upstream copyright headers in the active `src/` tree.

SecureCode Lab's application-specific components, including its authentication and authorization configuration, registration workflow, security filters, rate-limiting mechanisms, audit logging, and automated tests, were developed for this project and are distributed under the Apache License 2.0 (SPDX-License-Identifier: Apache-2.0). The project references architectural concepts from the Spring Security Samples repository, while the relevant application components were subsequently independently reimplemented to meet SecureCode Lab's own functional and security requirements. Third-party frameworks and libraries remain subject to their respective licenses.

### Disclaimer & Trademark Notice
SecureCode Lab is an independent educational and application security learning platform. It is **not** affiliated with, endorsed by, sponsored by, or maintained by VMware, Broadcom, the Spring Framework project, or any of their affiliates.

*Spring*, *Spring Boot*, and *Spring Security* are registered trademarks of Broadcom Inc. or its subsidiaries.

For complete license terms, see **[LICENSE](LICENSE)**. For detailed attribution and dependency notices, see **[NOTICE](NOTICE)**.
