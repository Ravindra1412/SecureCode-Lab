# SecureCode Lab — Application Security Testing Platform

![Java](https://img.shields.io/badge/Java-23-ED8B00?logo=openjdk&logoColor=white)
![Spring Boot](https://img.shields.io/badge/Spring_Boot-3.5.16-6DB33F?logo=springboot&logoColor=white)
![Spring Security](https://img.shields.io/badge/Spring_Security-6.5.11-6DB33F?logo=springsecurity&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-155%20Passing-brightgreen?logo=junit5&logoColor=white)
![License](https://img.shields.io/badge/License-Portfolio_Evaluation_%E2%80%94_All_Rights_Reserved-blue.svg)

SecureCode Lab is an application security testing, research, and learning platform built with **Java 23**, **Spring Boot 3.5.16**, and **Spring Security 6.5.11**. It demonstrates defense-in-depth engineering practices, defensive programming patterns, and automated security verification.

The platform provides a concrete implementation of database-backed authentication, role-based access control (RBAC), secure registration with BCrypt UTF-8 byte boundary enforcement, bounded-memory sliding-window rate limiting, structured security audit logging with CRLF injection neutralization, session fixation defense, synchronizer token CSRF protection, hardened browser security headers, and an automated regression test suite of **155 passing tests**.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Problem Statement & Engineering Objectives](#2-problem-statement-engineering-objectives)
3. [Core Security Features](#3-core-security-features)
4. [Technology Stack & Build Dependencies](#4-technology-stack-build-dependencies)
5. [End-to-End Application Workflows](#5-end-to-end-application-workflows)
   - [5.1 User Registration Workflow](#51-user-registration-workflow)
   - [5.2 Login & Authentication Workflow](#52-login-authentication-workflow)
   - [5.3 Role-Based Access Control (RBAC) Workflow](#53-role-based-access-control-rbac-workflow)
   - [5.4 Session Termination & Logout Workflow](#54-session-termination-logout-workflow)
6. [System Architecture](#6-system-architecture)
7. [Security Filter Chain & Request Lifecycle](#7-security-filter-chain-request-lifecycle)
8. [Security Implementation Deep Dive](#8-security-implementation-deep-dive)
   - [8.1 Password Security and BCrypt](#81-password-security-and-bcrypt)
   - [8.2 UTF-8 Byte-Length Boundary Protection](#82-utf-8-byte-length-boundary-protection)
   - [8.3 Sliding-Window Rate Limiting and Concurrency Controls](#83-sliding-window-rate-limiting-and-concurrency-controls)
   - [8.4 Security Audit Logging and Log-Injection Neutralization](#84-security-audit-logging-and-log-injection-neutralization)
   - [8.5 Role-Based Access Control](#85-role-based-access-control)
   - [8.6 CSRF Protection and Session Hardening](#86-csrf-protection-and-session-hardening)
   - [8.7 Security Headers and Cookie Configuration](#87-security-headers-and-cookie-configuration)
   - [8.8 Reverse-Proxy Trust Configuration](#88-reverse-proxy-trust-configuration)
9. [Database Architecture & Schema Migrations](#9-database-architecture-schema-migrations)
10. [Project Directory Structure & Package Responsibilities](#10-project-directory-structure-package-responsibilities)
11. [Local Setup & Quickstart](#11-local-setup-quickstart)
12. [Production Deployment Configuration](#12-production-deployment-configuration)
13. [Automated Testing & Verification Baseline](#13-automated-testing-verification-baseline)
14. [Known Technical Limitations](#14-known-technical-limitations)
15. [Specialized Technical Documentation](#15-specialized-technical-documentation)
16. [Author & Project Information](#16-author-project-information)

---

## 1. Project Overview

Many web applications implement authentication and access controls superficially—relying on standard framework conventions without considering subtle cryptographic limitations, boundary conditions, concurrent race conditions, or production deployment realities.

SecureCode Lab demonstrates how to engineer and verify defensive controls in Spring Boot applications. Designed as an application security engineering portfolio project, it bridges the gap between theoretical vulnerability classifications and concrete, verified implementations:
- **Defense-in-Depth:** Multiple complementary layers protect sensitive resources. Rate limiting gates authentication prior to credential evaluation; database constraints catch race conditions that bypass service-layer pre-checks.
- **Fail-Secure Defaults:** Authentication failures return identical user-facing error indicators to prevent account enumeration; unhandled exceptions are routed to hardened error views suppressing stack traces.
- **Defensive Programming:** Untrusted user input is strictly validated via dedicated DTOs, passwords are wiped from memory on validation failure, and log parameters are sanitized against CRLF delimiter injection.
- **Automated Verification:** Every security control is backed by automated JUnit 5 regression tests executing within the Gradle build lifecycle.

---

## 2. Problem Statement & Engineering Objectives

### Problem Statement
Standard web application stacks frequently suffer from security vulnerabilities that emerge at component boundaries:
1. **BCrypt Silent Truncation (CWE-521, CWE-20):** Native BCrypt truncates passwords after 72 bytes. Passwords longer than 72 bytes silently ignore trailing characters, allowing potential authentication bypass.
2. **Authentication Abuse & DoS (CWE-307, CWE-400):** Unthrottled authentication endpoints allow adversaries to mount credential stuffing attacks and exhaust server CPU cycles through repetitive BCrypt hashing.
3. **Broken Access Control & Privilege Escalation (CWE-285):** Incomplete URL path matching allows unauthorized users to access restricted administrative pathways.
4. **Log Injection (CWE-117):** Logging raw user input permits attackers to inject Carriage Return/Line Feed (CRLF) characters, spoofing audit entries or corrupting log parsers.
5. **Credential Exposure (CWE-532, CWE-209):** Re-displaying raw passwords in form error templates or exposing stack traces in browser error pages discloses sensitive technical data.
6. **Session Hijacking & Fixation (CWE-384, CWE-613):** Failure to rotate session identifiers upon authentication or failure to invalidate session cookies upon logout enables session hijacking.
7. **Reverse Proxy Header Spoofing (CWE-345):** Trusting arbitrary `X-Forwarded-For` headers from untrusted clients permits rate-limit bypasses and audit spoofing.

### Engineering Objectives
- **Practical Security Engineering:** Implement concrete, robust defensive mechanisms using idiomatic Java 23 and Spring Security 6.
- **Defensive Input Handling:** Enforce strict DTO isolation, input length bounds, byte-level measurements, and credential wiping.
- **Bounded Resource Utilization:** Ensure in-memory tracking structures are strictly bounded to prevent heap exhaustion.
- **Automated Verification Baseline:** Validate every security gate, exception path, and exploit mitigation through automated regression tests.
- **Separation of Concerns:** Separate local development conveniences from hardened production configurations.

---

## 3. Core Security Features

| Security Area | Implementation | Defensive Purpose |
|---|---|---|
| **Password Boundary Enforcement** | `PasswordPolicyService.validateByteLength()` | Measures password UTF-8 byte length ($\le 72$ bytes) prior to hashing, mitigating BCrypt silent truncation attacks (CWE-521). |
| **Multi-Mechanism Authentication** | `DaoAuthenticationProvider` & `DatabaseUserDetailsService` | Form Login (`POST /login`) and HTTP Basic backed by database credentials; suppresses `UsernameNotFoundException` to prevent user enumeration (CWE-204). |
| **Sliding-Window Rate Limiting** | `RateLimitingFilter` & `RateLimiterService` | Enforces 5 login failures per 60s, 3 registrations per 60s, in-flight permit gating, and a 10,000-entry bounded heap map. |
| **Role-Based Access Control** | `AuthorizationFilter` with path rules (`/admin/**`) | Restricts administrative operations to authenticated principals with `ROLE_ADMIN`; rejects unauthorized users with HTTP 403 Forbidden. |
| **Structured Audit Logging** | `SecurityAuditService` & `AuthenticationAuditListener` | Records key security events to a dedicated SLF4J channel with CRLF and control-character neutralization (CWE-117) and zero credential display (CWE-532). |
| **CSRF Defense** | Spring Security `CsrfFilter` (Synchronizer Token) | Enforces CSRF tokens on all state-changing HTTP methods (`POST`, `PUT`, `DELETE`); rejects cross-session tokens with HTTP 403 Forbidden. |
| **Session Fixation Defense** | `sessionFixation().changeSessionId()` | Generates a new session identifier upon authentication while preserving session attributes, preventing session fixation (CWE-384). |
| **Session Invalidation & Cookie Deletion** | Custom logout handler | Terminates server HTTP session, clears `SecurityContext`, and deletes `JSESSIONID` cookie (`Max-Age=0`) upon `POST /logout`. |
| **Browser Security Headers** | Hardened `HeaderWriterFilter` directives | Emits strict CSP (`default-src 'self'`), Referrer-Policy, X-Frame-Options (`DENY`), X-Content-Type-Options (`nosniff`), HSTS, and Cache-Control. |
| **Reverse Proxy Trust Boundary** | Embedded Tomcat native `RemoteIpValve` | Restricts trusted proxy headers to loopback (`127\\.0\\.0\\.1|::1`) by default, with scoped regex override via `FORWARDED_INTERNAL_PROXIES`. |
| **Error Information Disclosure** | Branded `error.html` view template | Completely suppresses server stack traces, framework versions, and exception messages from client responses (CWE-209). |

---

## 4. Technology Stack & Build Dependencies

All versions are actively managed via Gradle build configuration and Spring Boot parent dependencies:

| Layer / Component | Technology | Version | Architectural Role |
|---|---|:---:|---|
| **Language Runtime** | Java (OpenJDK) | `23` | Core programming language configured via Gradle Toolchain |
| **Core Framework** | Spring Boot | `3.5.16` | Application bootstrap, dependency injection, and MVC dispatching |
| **Security Framework** | Spring Security | `6.5.11` | Filter chain, authentication providers, RBAC, CSRF, and headers |
| **Embedded Container** | Apache Tomcat | `10.1.55` | Embedded servlet container with native `RemoteIpValve` support |
| **Persistence / ORM** | Spring Data JPA / Hibernate | `6.6.53.Final` | Object-relational mapping, repositories, and parameterized queries |
| **Database (Production)** | PostgreSQL JDBC Driver | `42.7.14` | Production relational database driver |
| **Database (Dev & Test)** | H2 Database Engine | `2.3.232` | In-memory database running in PostgreSQL compatibility mode |
| **Database Migrations** | Flyway Core | `11.7.2` | Version-controlled schema migrations (`V1__create_users_table.sql`) |
| **Template Engine** | Thymeleaf Spring 6 | `3.1.5.RELEASE` | Server-side HTML rendering with contextual auto-escaping |
| **Input Validation** | Jakarta Bean Validation / Hibernate | `8.0.3.Final` | Declarative DTO validation constraints (`@Size`, `@Pattern`, `@NotBlank`) |
| **Logging Subsystem** | Logback / SLF4J | `1.5.34` / `2.0.18` | Structured security audit event emission |
| **Test Framework** | JUnit 5 / Spring Security Test | `5.12.2` | Automated integration and unit testing framework |
| **Build Automation** | Gradle Wrapper | `8.10.2` | Multi-platform build automation tool |

---

## 5. End-to-End Application Workflows

The application coordinates multiple defensive gates across its primary user journeys. The following workflows illustrate the exact sequence executed by the application.

### 5.1 User Registration Workflow

Registration requests bind to a dedicated `RegistrationForm` DTO. Because `CsrfFilter` precedes `RateLimitingFilter`, requests with missing or invalid CSRF tokens are rejected with HTTP 403 Forbidden without consuming registration quota. For valid requests, quota is consumed before MVC validation or BCrypt hashing, and passwords are wiped from memory on validation failure.

```mermaid
flowchart TD
    RegStart(["Client: GET /register"]) --> RegForm["Render Registration View (register.html)"]
    RegForm --> RegSubmit["Client Submits: POST /register<br/>(username, password, confirmPassword, _csrf)"]

    RegSubmit --> RegCSRF{"CsrfFilter<br/>Synchronizer Token"}
    RegCSRF -- "Invalid / Missing" --> Reg403["HTTP 403 Forbidden<br/>(Quota Not Consumed)"]
    RegCSRF -- "Valid Token" --> RegRate{"RateLimitingFilter<br/>Quota Check<br/>(Max 3 / 60s)"}

    RegRate -- "Exceeded (>3)" --> Reg429["HTTP 429 Too Many Requests<br/>(Retry-After Header + Audit Log)"]
    RegRate -- "Allowed" --> RegBeanVal{"Jakarta Bean Validation<br/>(@Pattern, @Size 8-64)"}

    RegBeanVal -- "Invalid Input" --> RegWipe1["Wipe Passwords from DTO & BindingResult<br/>Log REGISTRATION_FAILURE"]
    RegWipe1 --> RegReRender["Re-render register.html with Field Errors"]

    RegBeanVal -- "Valid Input" --> RegPolicy{"PasswordPolicyService<br/>validateRegistrationPolicy()"}
    RegPolicy -- "Violation (>72 bytes / Mismatch)" --> RegWipe2["Wipe Passwords from DTO & BindingResult<br/>Log REGISTRATION_FAILURE"]
    RegWipe2 --> RegReRender

    RegPolicy -- "Policy Passed" --> RegPreCheck{"UserRepository<br/>findByUsername() Pre-check"}
    RegPreCheck -- "Taken" --> RegWipe3["Wipe Passwords from DTO & BindingResult<br/>DuplicateUsernameException"]
    RegWipe3 --> RegReRender

    RegPreCheck -- "Available" --> RegHash["BCrypt Password Encoding (Cost Factor 10)<br/>Assign ROLE_USER, enabled=true"]
    RegHash --> RegSave[("Save UserEntity to Database<br/>(app_users table)")]

    RegSave -- "Concurrent Collision" --> RegRaceCatch["Catch DataIntegrityViolationException<br/>(uk_app_users_username constraint)"]
    RegRaceCatch --> RegWipe3

    RegSave -- "Persisted Successfully" --> RegSuccess["Log REGISTRATION_SUCCESS<br/>302 Redirect to /login"]
```

### 5.2 Login & Authentication Workflow

Authentication supports both Form Login (`POST /login`) and HTTP Basic. Form Login takes precedence if both are present. `CsrfFilter` validates the synchronizer token for Form Login prior to rate-limiter tracker lease acquisition. Admitted requests evaluate credentials against database hashes; failed attempts update the IP's sliding-window failure counter, and successful logins trigger session ID rotation.

```mermaid
flowchart TD
    LoginStart(["Client Submits Credentials<br/>(POST /login or HTTP Basic)"]) --> AuthTypeCheck{"Authentication Type"}

    AuthTypeCheck -- "Form Login (POST /login)" --> FormCSRF{"CsrfFilter<br/>Valid _csrf Token?"}
    FormCSRF -- "Invalid Token" --> Form403["HTTP 403 Forbidden<br/>(No Quota Consumed)"]
    FormCSRF -- "Valid Token" --> LoginRate{"RateLimitingFilter<br/>Per-IP Quota & Concurrency<br/>(Max 5 Fails / 60s)"}

    AuthTypeCheck -- "HTTP Basic Header" --> BasicCSRF{"CsrfFilter<br/>Safe Method (GET) or Valid _csrf?"}
    BasicCSRF -- "Passed" --> LoginRate

    LoginRate -- "Exceeded (>=5 Fails / In-Flight Cap)" --> Login429["HTTP 429 Too Many Requests<br/>(Retry-After Header + Audit Event)"]
    LoginRate -- "Capacity Saturated (10k IPs)" --> LoginCap429["HTTP 429 Too Many Requests<br/>(RATE_LIMITER_CAPACITY_EXHAUSTED)"]

    LoginRate -- "Admitted" --> BindThread["Bind Client IP to ThreadLocal<br/>Acquire Tracker Lease"]

    BindThread --> FormOrBasic{"Dispatch Filter"}
    FormOrBasic -- "Form Login" --> FormAuth["UsernamePasswordAuthenticationFilter"]
    FormOrBasic -- "HTTP Basic" --> BasicAuth["BasicAuthenticationFilter<br/>(Stateless Header Evaluation)"]

    FormAuth --> Provider["DaoAuthenticationProvider<br/>authenticate()"]
    BasicAuth --> Provider

    Provider --> UserLookup["DatabaseUserDetailsService<br/>loadUserByUsername()"]
    UserLookup --> DBQuery[("UserRepository.findByUsername()<br/>(app_users table)")]

    DBQuery --> CredCheck{"User Exists &<br/>BCrypt Hash Matches?"}

    CredCheck -- "Mismatch / Not Found" --> AuthFail["AuthenticationAuditListener<br/>Record Failure Timestamp in Sliding Window<br/>Log LOGIN_FAILURE"]
    AuthFail --> AuthFailResp["Form: 302 Redirect to /login?error<br/>Basic: 401 Unauthorized Challenge"]

    CredCheck -- "Credentials Valid" --> AuthSuccess["Rotate Session ID (changeSessionId)<br/>AuthenticationAuditListener<br/>Log LOGIN_SUCCESS"]
    AuthSuccess --> AuthSuccessResp["Form: 302 Redirect to / (Home Dashboard)<br/>Basic: Dispatches to Requested Resource"]

    AuthFailResp --> CleanUp["Finally: Clear ThreadLocal IP<br/>Release In-Flight Authentication Permit"]
    AuthSuccessResp --> CleanUp
```

### 5.3 Role-Based Access Control (RBAC) Workflow

Incoming requests are evaluated against path-based authorization boundaries. Non-administrative users attempting to reach administrative endpoints are rejected with HTTP 403 Forbidden and logged as security violations.

```mermaid
flowchart TD
    ReqEntry(["Client Request to URL"]) --> AuthFilter{"AuthorizationFilter<br/>URL Path Evaluation"}

    AuthFilter -- "Path: /register or /error" --> PermitAll["permitAll()<br/>Dispatch to Controller / View (200 OK)"]

    AuthFilter -- "Path: /admin or /admin/**" --> AdminAuthCheck{"Is Client Authenticated?"}
    AdminAuthCheck -- "No (Anonymous)" --> AdminRedir["Form: 302 Redirect to /login<br/>Basic: 401 Unauthorized Challenge"]
    AdminAuthCheck -- "Yes" --> AdminRoleCheck{"Has Authority ROLE_ADMIN?"}

    AdminRoleCheck -- "No (ROLE_USER)" --> AdminDenied["AuditAccessDeniedHandler Intercepts<br/>Log ACCESS_DENIED Event<br/>HTTP 403 Forbidden Response"]
    AdminRoleCheck -- "Yes (ROLE_ADMIN)" --> AdminAllow["AdminController.adminConsole()<br/>Log ADMIN_CONSOLE_ACCESS Event<br/>Render admin.html (200 OK)"]

    AuthFilter -- "Path: / (Home) or Any Other URL" --> AnyAuthCheck{"Is Client Authenticated?"}
    AnyAuthCheck -- "No (Anonymous)" --> HomeRedir["Form: 302 Redirect to /login<br/>Basic: 401 Unauthorized Challenge"]
    AnyAuthCheck -- "Yes (ROLE_USER / ROLE_ADMIN)" --> HomeAllow["HomeController.showHomePage()<br/>Render index.html (200 OK)"]
```

### 5.4 Session Termination & Logout Workflow

Session termination invalidates the server session, clears authentication tokens, and removes the client session cookie.

```mermaid
flowchart TD
    LogoutStart(["Client Submits: POST /logout<br/>(with valid _csrf token)"]) --> LogoutCSRF{"CsrfFilter<br/>Validate Synchronizer Token"}

    LogoutCSRF -- "Invalid / Missing Token" --> Logout403["HTTP 403 Forbidden"]
    LogoutCSRF -- "Valid Token" --> LogoutHandler["Spring Security LogoutFilter & Custom Handlers"]

    LogoutHandler --> InvalidateSession["Invalidate Server HttpSession<br/>(invalidateHttpSession=true)"]
    InvalidateSession --> ClearContext["Clear SecurityContextHolder Authentication<br/>(clearAuthentication=true)"]
    ClearContext --> DeleteCookie["Delete Client Session Cookie<br/>Set-Cookie: JSESSIONID=; Max-Age=0; Path=/"]
    DeleteCookie --> LogoutRedirect["302 Redirect to /login?logout"]
```

---

## 6. System Architecture

SecureCode Lab is organized into five decoupled architectural layers following enterprise Spring Boot design principles:

```mermaid
flowchart TD
    Client["Client Browser / REST Client"] --> Ingress["Reverse Proxy / Ingress Valve<br/>(Tomcat RemoteIpValve)"]
    Ingress --> FilterChain["Spring Security Filter Chain"]

    subgraph Security_Layer ["1. Security & Interception Layer"]
        FilterChain --> HWF["HeaderWriterFilter (CSP, XFO, HSTS, Referrer)"]
        HWF --> CSRF["CsrfFilter (Synchronizer Token Defense)"]
        CSRF --> RLF["RateLimitingFilter (Custom OncePerRequestFilter)"]
        RLF --> UPAF["UsernamePasswordAuthenticationFilter (POST /login)"]
        UPAF --> BAF["BasicAuthenticationFilter (HTTP Basic)"]
        BAF --> AF["AuthorizationFilter (RBAC Matchers)"]
        AF -.->|Access Denied| DeniedHandler["AuditAccessDeniedHandler (HTTP 403)"]
        UPAF -.->|Auth Events| AuditListener["AuthenticationAuditListener"]
        BAF -.->|Auth Events| AuditListener
    end

    subgraph Presentation_Layer ["2. Presentation Layer"]
        AF --> Dispatcher["Spring MVC DispatcherServlet"]
        Dispatcher --> RegCtrl["RegistrationController (/register)"]
        Dispatcher --> HomeCtrl["HomeController (/)"]
        Dispatcher --> AdminCtrl["AdminController (/admin)"]
        RegCtrl -.-> ViewRegister["register.html"]
        HomeCtrl -.-> ViewIndex["index.html"]
        AdminCtrl -.-> ViewAdmin["admin.html"]
        Dispatcher -.-> ViewError["error.html (Hardened Error View)"]
    end

    subgraph Service_Layer ["3. Application & Business Logic Layer"]
        RegCtrl --> RegForm["RegistrationForm (DTO Validation)"]
        RegCtrl --> RegService["RegistrationService"]
        RegService --> PolicyService["PasswordPolicyService<br/>(UTF-8 Byte Boundary & Encoding)"]
        PolicyService --> PasswordEncoder["DelegatingPasswordEncoder<br/>(BCrypt Cost Factor 10)"]
        UPAF --> AuthProvider["DaoAuthenticationProvider"]
        BAF --> AuthProvider
        AuthProvider --> UserDetailsService["DatabaseUserDetailsService"]
        AuthProvider --> PasswordEncoder
        RLF --> RateLimiter["RateLimiterService<br/>(Sliding Window, Bounded 10k Capacity)"]
        AuditListener --> AuditService["SecurityAuditService<br/>(CRLF & Delimiter Neutralization)"]
        DeniedHandler --> AuditService
        AdminCtrl --> AuditService
        RegCtrl --> AuditService
        RLF --> AuditService
    end

    subgraph Persistence_Layer ["4. Persistence & Data Layer"]
        RegService --> UserRepo["UserRepository (Spring Data JPA)"]
        UserDetailsService --> UserRepo
        UserRepo --> Database[("Database Catalog (app_users)<br/>PostgreSQL 15+ (Prod) / H2 (Dev/Test)")]
        Flyway["Flyway Migration Engine<br/>(V1__create_users_table.sql)"] -.-> Database
    end

    subgraph Infra_Layer ["5. Configuration & Infrastructure Layer"]
        ProfileBase["application.properties (Base Config)"]
        ProfileDev["application-dev.properties (File-Based H2, Dev Seeder)"]
        ProfileProd["application-prod.properties (PostgreSQL, HTTPS Cookies)"]
        DevSeeder["DevelopmentDataInitializer (@Profile 'dev')"]
        DevSeeder -.->|Seed User| UserRepo
    end

    AuditService --> SLF4J["SLF4J Dedicated Channel<br/>org.securecode.lab.audit.SecurityAuditLogger"]
```

### Architectural Layer Responsibilities
1. **Security & Interception Layer:** Intercepts every HTTP request prior to controller execution. Positions rate limiting before credential evaluation to prevent brute-force attacks and CPU exhaustion from expensive BCrypt hashing.
2. **Presentation Layer:** Handles web MVC routing, binds client submissions to isolated DTOs, wipes raw credentials from memory upon validation failure, and renders server-side Thymeleaf templates with contextual auto-escaping.
3. **Application & Business Logic Layer:** Orchestrates business transactions, enforces password policies (UTF-8 byte length, confirmation matching, username disparity), evaluates sliding-window quotas, and generates sanitized security audit events.
4. **Persistence & Data Layer:** Manages relational data access via Spring Data JPA parameterized queries and enforces database-level integrity constraints (`uk_app_users_username`) via Flyway schema migrations.
5. **Configuration & Infrastructure Layer:** Separates operational profiles (`dev` vs. `prod`), configures embedded container valves (`RemoteIpValve`), and isolates test/development bootstrap runners from production environments.

*For detailed architectural component designs and request lifecycles, see **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.*

---

## 7. Security Filter Chain & Request Lifecycle

Spring Security processes incoming HTTP requests through a deterministic chain of filters. In SecureCode Lab, the custom `RateLimitingFilter` is explicitly inserted **before** `UsernamePasswordAuthenticationFilter` via `http.addFilterBefore(rateLimitingFilter, UsernamePasswordAuthenticationFilter.class)`.

Because standard filters (`HeaderWriterFilter` and `CsrfFilter`) precede authentication filters in the default Spring Security filter chain, security headers and CSRF tokens are evaluated first:
1. Requests with invalid or missing CSRF tokens are rejected immediately with **HTTP 403 Forbidden**, ensuring that unauthenticated CSRF attacks do not consume the client's rate-limiting quota.
2. Legitimate state-changing requests passing CSRF validation are evaluated by `RateLimitingFilter` before CPU-expensive BCrypt hashing or database lookups can take place.

### Configured Filter Order

| Order | Filter Class | Registration & Placement | Security Responsibility |
|:---:|---|---|---|
| **1** | `HeaderWriterFilter` | Spring Security Standard Filter | Attaches browser defense headers (`Content-Security-Policy`, `Referrer-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Strict-Transport-Security`, `Cache-Control`) to all outgoing responses, including error and challenge responses. |
| **2** | `CsrfFilter` | Spring Security Standard Filter | Enforces synchronizer token validation on state-changing requests (`POST /login`, `POST /register`, `POST /logout`); invalid tokens are rejected with HTTP 403 Forbidden without consuming rate-limiting quotas. |
| **3** | `RateLimitingFilter` | Custom `OncePerRequestFilter`<br/>`addFilterBefore(UsernamePasswordAuthenticationFilter)` | Intercepts requests to `/login` and `/register`; enforces sliding-window quotas, concurrent permit gating, and capacity bounds before credential handling or BCrypt hashing. |
| **4** | `UsernamePasswordAuthenticationFilter` | Spring Security Standard Filter<br/>`formLogin(Customizer.withDefaults())` | Intercepts Form Login `POST /login`; extracts credentials, invokes `DaoAuthenticationProvider`, and triggers session ID rotation. |
| **5** | `BasicAuthenticationFilter` | Spring Security Standard Filter<br/>`httpBasic(Customizer.withDefaults())` | Intercepts requests bearing `Authorization: Basic ...` headers and validates credentials against `DaoAuthenticationProvider`. |
| **6** | `AuthorizationFilter` | Spring Security Standard Filter<br/>`authorizeHttpRequests(...)` | Evaluates URL path authorization boundaries (`/register`, `/error`, `/admin/**`, and root context `/`). |

### Filter Chain Processing Sequence

```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant HWF as 1. HeaderWriterFilter
    participant CSRF as 2. CsrfFilter
    participant RLF as 3. RateLimitingFilter
    participant UPAF as 4. UsernamePasswordAuthFilter
    participant BAF as 5. BasicAuthenticationFilter
    participant AF as 6. AuthorizationFilter
    participant MVC as DispatcherServlet / Controller

    Client->>HWF: HTTP Request (e.g. POST /login or /register)
    Note over HWF: Attaches CSP, Referrer-Policy, XFO, nosniff, HSTS.
    HWF->>CSRF: Continue filter chain
    Note over CSRF: Validates synchronizer CSRF token (_csrf)
    alt Invalid / Missing CSRF Token
        CSRF-->>Client: HTTP 403 Forbidden (with security headers)
    else Valid Token or Safe Method (GET)
        CSRF->>RLF: Continue filter chain
        Note over RLF: 1. Checks memory capacity (<= 10,000 IPs).<br/>2. Evaluates sliding window quota.<br/>3. Evaluates in-flight permits.
        alt Rate Limit Exceeded
            RLF-->>Client: HTTP 429 Too Many Requests (Retry-After header)
        else Admitted
            Note over RLF: Binds client IP to ThreadLocal.
            RLF->>UPAF: Continue filter chain
            alt Is Form Login (POST /login)
                UPAF->>UPAF: Authenticate via DaoAuthenticationProvider
                Note over UPAF: Form Login takes precedence over Basic Auth.
            end
            UPAF->>BAF: Continue filter chain
            alt Is HTTP Basic (Authorization header)
                BAF->>BAF: Authenticate via DaoAuthenticationProvider
            end
            BAF->>AF: Continue filter chain
            Note over AF: Checks URL authorization (ROLE_USER, ROLE_ADMIN, permitAll)
            alt Authorization Denied
                AF-->>Client: AuditAccessDeniedHandler -> HTTP 403 Forbidden
            else Authorized
                AF->>MVC: Dispatch to target Controller method
                MVC-->>Client: Rendered HTML Template / Response
            end
            Note over RLF: Finally block: clears ThreadLocal IP & releases permit.
        end
    end
```

---

## 8. Security Implementation Deep Dive

### 8.1 Password Security and BCrypt
- **Cost Factor:** Passwords are hashed using BCrypt with a cost factor (strength) of `10`, representing $2^{10} = 1,024$ key expansion rounds.
- **Delegating Password Encoder:** Configured via `PasswordEncoderFactories.createDelegatingPasswordEncoder()`. Generated hashes carry the `{bcrypt}` prefix (e.g. `{bcrypt}$2a$10$...`), supporting seamless algorithm migration without breaking existing hashes.
- **Enumeration Defense:** In `DatabaseUserDetailsService`, nonexistent users result in a `UsernameNotFoundException`, which Spring Security's `DaoAuthenticationProvider` automatically masks as `BadCredentialsException` while executing a simulated password verification to normalize response timing (CWE-204).

### 8.2 UTF-8 Byte-Length Boundary Protection
Native BCrypt implementations operate on a maximum key length of **72 bytes**. Any bytes beyond 72 are silently truncated and ignored during hashing. If an application only validates password character length (e.g. `@Size(max = 64)`), multi-byte UTF-8 characters (such as emojis or non-Latin scripts) can exceed 72 bytes while remaining under the character limit:
- A 64-character password containing 4-byte characters totals 256 bytes; trailing bytes 73–256 are silently dropped.
- Attackers possessing the first 72 bytes can authenticate successfully regardless of trailing characters.

SecureCode Lab's `PasswordPolicyService` enforces explicit byte measurement before password hashing:

```java
// PasswordPolicyService.java
public void validateByteLength(String password) {
    if (password == null) {
        throw new PasswordPolicyException("Password cannot be null.");
    }
    byte[] passwordBytes = password.getBytes(StandardCharsets.UTF_8);
    if (passwordBytes.length > MAX_BCRYPT_BYTES) {
        throw new PasswordPolicyException(
                "Password exceeds maximum allowed size of 72 UTF-8 bytes (current size: " + passwordBytes.length + " bytes)."
        );
    }
}
```

- Passwords $\le 72$ UTF-8 bytes are accepted.
- Passwords $> 72$ UTF-8 bytes are rejected *before* `passwordEncoder.encode()` is invoked.
- Form validation failures trigger immediate credential wiping: raw passwords are removed from both `RegistrationForm` and Spring's `BindingResult` field errors before view rendering.

### 8.3 Sliding-Window Rate Limiting and Concurrency Controls
The in-memory `RateLimiterService` enforces multi-tiered abuse defense:
1. **Login Abuse Protection:** Max 5 failed attempts per 60 seconds per IP. The 6th attempt is blocked with **HTTP 429 Too Many Requests** and returns a `Retry-After` header.
2. **Registration Flooding Protection:** Max 3 registration submissions per 60 seconds per IP. The 4th submission is rejected with HTTP 429 before validation or hashing runs.
3. **In-Flight Concurrency Gating:** Concurrency per IP is constrained: `inFlight < (5 - unexpiredFailures)`. Requests exceeding concurrency are rejected immediately.
4. **Bounded Memory Management:** Tracking storage is capped at **10,000 distinct IP entries** to protect against heap exhaustion. Active leases protect in-flight requests from eviction sweeps. If saturated with active requests, returns HTTP 429 with `Retry-After: 5` and emits a `RATE_LIMITER_CAPACITY_EXHAUSTED` audit event.
5. **Uniform Loopback Enforcement:** Rate limits apply uniformly across all client IP addresses; `127.0.0.1` and `::1` receive identical enforcement.

### 8.4 Security Audit Logging and Log-Injection Neutralization
Structured security events are emitted to a dedicated SLF4J category (`org.securecode.lab.audit.SecurityAuditLogger`):
- **Log Injection Neutralization (CWE-117):** Untrusted inputs are sanitized via `SecurityAuditService.sanitize()`:
  1. Strips Carriage Return (`\r`), Line Feed (`\n`), Tabs (`\t`), and ASCII control characters (`\p{Cntrl}`).
  2. Truncates untrusted fields to 50 characters *before* escaping.
  3. Escapes backslashes (`\\`) and double quotes (`\"`).
- **Zero Credential Exposure (CWE-532):** Passwords and password hashes never appear in audit events.
- **Event Types Recorded:** `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `REGISTRATION_SUCCESS`, `REGISTRATION_FAILURE`, `ACCESS_DENIED`, `ADMIN_CONSOLE_ACCESS`, `LOGIN_THROTTLED`, `REGISTRATION_THROTTLED`, and `RATE_LIMITER_CAPACITY_EXHAUSTED`.
- **Event-Driven Architecture:** Authentication events are published synchronously through Spring's `ApplicationEventPublisher` and captured by `AuthenticationAuditListener`.

### 8.5 Role-Based Access Control
- Public paths (`/register`, `/error`) are explicitly configured with `permitAll()`.
- Administrative paths (`/admin`, `/admin/**`) require the `ROLE_ADMIN` authority.
- All other endpoints (including `/`) require an authenticated principal (`authenticated()`).
- When a `ROLE_USER` principal attempts to access `/admin`, `AuditAccessDeniedHandler` intercepts the rejection, emits a structured `ACCESS_DENIED` audit log event, and returns HTTP 403 Forbidden.

### 8.6 CSRF Protection and Session Hardening
- **Synchronizer Token Pattern:** State-changing requests (`POST /login`, `POST /register`, `POST /logout`) require a valid `_csrf` token. Cross-session or missing tokens return HTTP 403 Forbidden.
- **Session Fixation Defense:** Form Login executes `sessionFixation().changeSessionId()`, assigning a fresh session ID while preserving pre-login session state.
- **Session Termination on Logout:** `POST /logout` invalidates the server-side HTTP session, clears the `SecurityContext`, and removes the client cookie (`Set-Cookie: JSESSIONID=; Max-Age=0`).

### 8.7 Security Headers and Cookie Configuration
Every HTTP response carries hardened security headers configured in `SecurityConfiguration`:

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

- **Cookie Flags:** `HttpOnly=true` (mitigates script cookie theft), `SameSite=Lax` (mitigates cross-site POST CSRF), and `Secure=true` in production (enforces HTTPS transmission).

### 8.8 Reverse-Proxy Trust Configuration
In deployments behind reverse proxies or load balancers, client IP addresses must be retrieved from `X-Forwarded-For` without permitting untrusted clients to spoof their source address:
- Configured with `server.forward-headers-strategy=native` using Tomcat's native `RemoteIpValve`.
- **Narrow Default Boundary:** Trusted internal proxies default strictly to loopback (`127\\.0\\.0\\.1|::1`).
- **Configurable Boundary:** Upstream proxy regular expressions can be supplied via the `FORWARDED_INTERNAL_PROXIES` environment variable.
- Direct connections from untrusted IP addresses providing forged `X-Forwarded-For` headers are ignored; Tomcat preserves the true socket remote address.

---

## 9. Database Architecture & Schema Migrations

The database catalog is version-controlled via Flyway in [`V1__create_users_table.sql`](src/main/resources/db/migration/V1__create_users_table.sql):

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

### Key Schema Design Decisions
- **`uk_app_users_username` Unique Constraint:** Prevents duplicate accounts under concurrent registration race conditions. If two threads register the same username simultaneously, the database raises a unique constraint violation that `RegistrationService` catches and translates into a user-friendly error.
- **ANSI SQL Case-Sensitivity:** Under standard PostgreSQL and H2 in PostgreSQL compatibility mode, `VARCHAR` comparisons and unique constraints are case-sensitive. `casinguser` and `CasingUser` are treated as distinct identities.
- **Hibernate Schema Validation:** `spring.jpa.hibernate.ddl-auto=validate` guarantees the `UserEntity` definition matches the database catalog on startup, failing fast if discrepancies exist.

---

## 10. Project Directory Structure & Package Responsibilities

```
SecureCode-Lab/
├── build.gradle                                  # Gradle build script and dependency declarations
├── settings.gradle                               # Project configuration
├── gradlew / gradlew.bat                         # Gradle 8.10.2 wrapper scripts
├── gradle/wrapper/                               # Gradle wrapper JAR and properties
├── LICENSE                                       # Proprietary portfolio evaluation license
├── NOTICE                                        # Project attribution and provenance notice
├── README.md                                     # Core application documentation
├── docs/                                         # Specialized technical documentation
│   ├── ARCHITECTURE.md                           # Architectural component designs & request flows
│   ├── SECURITY.md                               # Security threat mitigations & CWE mappings
│   ├── SETUP.md                                  # Environment setup & configuration guide
│   └── TESTING.md                                # Automated testing guide & test results
├── src/
│   ├── main/
│   │   ├── java/org/securecode/lab/
│   │   │   ├── SecureCodeLabApplication.java     # Spring Boot application bootstrap entry point
│   │   │   ├── audit/                            # Security auditing, event listeners, and log sanitization
│   │   │   │   ├── AuditAccessDeniedHandler.java # Handles HTTP 403 events and emits ACCESS_DENIED audit logs
│   │   │   │   ├── AuthenticationAuditListener.java # Captures auth success/failure events and updates rate limiter
│   │   │   │   └── SecurityAuditService.java     # Formats structured audit logs with CRLF injection defense
│   │   │   ├── bootstrap/                        # Development-only startup seed runners
│   │   │   │   └── DevelopmentDataInitializer.java # Seeds sample user under 'dev' profile (@Profile("dev"))
│   │   │   ├── config/                           # Spring Security filter chain and infrastructure configuration
│   │   │   │   └── SecurityConfiguration.java    # Configures security filter chain, RBAC, headers, and logout
│   │   │   ├── controller/                       # Spring MVC web controllers handling HTTP requests
│   │   │   │   ├── AdminController.java          # Serves protected /admin dashboard (requires ROLE_ADMIN)
│   │   │   │   ├── HomeController.java           # Serves authenticated root context / (index.html)
│   │   │   │   └── RegistrationController.java   # Serves /register form and processes registration submissions
│   │   │   ├── dto/                              # Data Transfer Objects isolating client input from JPA entities
│   │   │   │   └── RegistrationForm.java         # Registration form DTO with Jakarta Bean Validation rules
│   │   │   ├── entity/                           # JPA persistent entities mapping to database tables
│   │   │   │   └── UserEntity.java               # JPA entity mapping user credentials to app_users table
│   │   │   ├── exception/                        # Custom domain and security exception definitions
│   │   │   │   ├── DuplicateUsernameException.java # Thrown when username collisions occur
│   │   │   │   └── PasswordPolicyException.java  # Thrown when password policy rules are violated
│   │   │   ├── ratelimit/                        # Bounded sliding-window rate limiting and concurrency controls
│   │   │   │   ├── RateLimiterService.java       # Thread-safe sliding-window tracker (10,000 IP capacity limit)
│   │   │   │   └── RateLimitingFilter.java       # Security filter intercepting /login and /register attempts
│   │   │   ├── repository/                       # Spring Data JPA data access repositories
│   │   │   │   └── UserRepository.java           # JPA repository providing parameterized SQL queries
│   │   │   └── service/                          # Application business logic and domain policy services
│   │   │       ├── DatabaseUserDetailsService.java # UserDetailsService bridge retrieving credentials from DB
│   │   │       ├── PasswordPolicyService.java    # Enforces 72-byte UTF-8 limit, disparity, and safe encoding
│   │   │       └── RegistrationService.java      # Orchestrates user creation and mass-assignment protection
│   │   └── resources/
│   │       ├── application.properties            # Base application configuration (Flyway, JPA validation)
│   │       ├── application-dev.properties        # Development profile configuration (Persistent file-based H2 database)
│   │       ├── application-prod.properties       # Production profile configuration (PostgreSQL, HTTPS cookies)
│   │       ├── db/migration/                     # Versioned Flyway SQL migration scripts
│   │       │   └── V1__create_users_table.sql    # Schema migration creating app_users table and constraints
│   │       └── templates/                        # Server-side Thymeleaf HTML view templates
│   │           ├── admin.html                    # Administrative console view template
│   │           ├── error.html                    # Branded error view template suppressing stack traces
│   │           ├── index.html                    # Authenticated home dashboard view template
│   │           └── register.html                 # User registration form view template
│   └── test/
│       ├── java/org/securecode/lab/              # Automated JUnit 5 integration and unit test suites
│       └── resources/
│           ├── application-test.properties       # Default test configuration (In-memory H2 database)
│           └── application-postgres-test.properties # PostgreSQL test configuration for manual verification
```

### Package Responsibilities
- `org.securecode.lab.audit`: Manages structured security audit logging, authentication event listeners, 403 access-denied handling, and log sanitization.
- `org.securecode.lab.bootstrap`: Provides development-only data seeders that populate initial accounts exclusively when the `dev` profile is active.
- `org.securecode.lab.config`: Configures the Spring Security filter chain, password encoders, HTTP headers, session management, and logout behaviors.
- `org.securecode.lab.controller`: Manages web request dispatching, model binding, and template rendering for public, protected, and administrative views.
- `org.securecode.lab.dto`: Encapsulates client-submitted form data with validation constraints, isolating persistence models from mass assignment.
- `org.securecode.lab.entity`: Defines JPA entities representing relational database tables and lifecycle audit timestamps.
- `org.securecode.lab.exception`: Declares custom domain exceptions that translate internal validation and constraint errors into safe client responses.
- `org.securecode.lab.ratelimit`: Implements bounded in-memory sliding-window rate limiting and concurrency controls across sensitive endpoints.
- `org.securecode.lab.repository`: Declares Spring Data JPA repositories executing parameterized queries against the user catalog.
- `org.securecode.lab.service`: Implements core business logic, including registration orchestration, password policy enforcement, and user authentication bridging.
- `src/main/resources/db/migration`: Contains versioned Flyway SQL scripts defining database schemas, indexes, and constraints.
- `src/main/resources/templates`: Contains Thymeleaf HTML templates styled with contextual auto-escaping and zero credential re-display.

---

## 11. Local Setup & Quickstart

### Prerequisites
- **Java Development Kit (JDK):** Version 23 or higher (OpenJDK, Eclipse Temurin, or Amazon Corretto).
- **Git:** Version 2.30 or higher.
- **Operating System:** Linux, macOS, or Windows.

Verify your installed Java version:
```bash
java -version
```

### Clone and Verify Build
The repository includes the Gradle wrapper; no separate Gradle installation is required:

```bash
git clone https://github.com/Ravindra1412/SecureCode-Lab.git
cd SecureCode-Lab
```

### Running with the Development Profile (`dev`)
The development profile runs against a persistent file-based H2 database in PostgreSQL compatibility mode (`jdbc:h2:file:./data/securecode_dev;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH`), storing local data at `./data/securecode_dev.mv.db` (ignored by Git) so registered accounts persist across application restarts without duplicating the seeded development user:

**Linux / macOS:**
```bash
./gradlew bootRun --args='--spring.profiles.active=dev'
```

**Windows (PowerShell):**
```powershell
.\gradlew.bat bootRun --args="--spring.profiles.active=dev"
```

Once started, access the application at `http://localhost:8080/`:
- **Home Dashboard:** [http://localhost:8080/](http://localhost:8080/) (Requires authentication)
- **User Registration:** [http://localhost:8080/register](http://localhost:8080/register) (Public)
- **Login Endpoint:** [http://localhost:8080/login](http://localhost:8080/login)
- **Admin Console:** [http://localhost:8080/admin](http://localhost:8080/admin) (Requires `ROLE_ADMIN`)

> [!NOTE]
> **Development Credentials:** The `DevelopmentDataInitializer` automatically seeds a sample account (`user` / `password`) with `ROLE_USER` **only** when running under the `dev` profile. This initializer is disabled in test and production profiles.

### Running Automated Tests
Execute the complete test suite:

**Linux / macOS:**
```bash
./gradlew test
```

**Windows (PowerShell):**
```powershell
.\gradlew.bat test
```

---

## 12. Production Deployment Configuration

In production (`prod` profile), the application connects to a PostgreSQL instance, enforces HTTPS session cookies, activates Tomcat's native `RemoteIpValve`, and suppresses error details.

### Activating the Production Profile
```bash
java -Dspring.profiles.active=prod -jar build/libs/securecode-lab-0.0.1-SNAPSHOT.jar
```

### Required Production Environment Variables

| Environment Variable | Description | Example / Syntax |
|---|---|---|
| `SPRING_PROFILES_ACTIVE` | Active profile identifier | `prod` |
| `SPRING_DATASOURCE_URL` | PostgreSQL JDBC connection URL | `jdbc:postgresql://db.internal:5432/securecode_prod` |
| `SPRING_DATASOURCE_USERNAME` | Database username with least privilege | `app_user` |
| `SPRING_DATASOURCE_PASSWORD` | Strong database password | `[REDACTED_SECRET]` |
| `FORWARDED_INTERNAL_PROXIES` | Scoped Java regex for trusted reverse-proxy IPs | `10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}` or `127\\.0\\.0\\.1\|::1` |

> [!IMPORTANT]
> - `FORWARDED_INTERNAL_PROXIES` must be a valid Java regular expression matching IP addresses, not CIDR notation.
> - The production profile configuration has been validated via configuration testing; live production deployment requires external PostgreSQL 15+ hosting and TLS termination.

---

## 13. Automated Testing & Verification Baseline

The automated regression test suite was cleanly verified using Gradle:

```powershell
.\gradlew.bat clean test
```

### Verified Test Execution Summary
- **Build Result:** `BUILD SUCCESSFUL` (`6 actionable tasks: 6 executed`)
- **XML Test Report Location:** `build/test-results/test/` (**50** XML report files)
- **Total Tests Executed:** **155**
- **Passed:** **155**
- **Failed:** **0**
- **Errors:** **0**
- **Skipped:** **0**
- **Success Rate:** **100%**

### Test Suite Breakdown

| Package | Test Class | Tests | Scope & Security Assertions |
|---|---|:---:|---|
| `org.securecode.lab` | `SecureCodeLabApplicationTests` | 6 | Context bootstrapping, profile isolation, unauthenticated routing, and credential flows. |
| `org.securecode.lab.audit` | `SecurityAuditLoggingTests` | 14 | Authentication/authorization auditing, credential leakage prevention, and CRLF injection neutralization. |
| `org.securecode.lab.bootstrap` | `DevelopmentPersistenceTests` | 2 | Persistent file-based dev H2 configuration and account survival across shutdown/restart. |
| `org.securecode.lab.migration` | `FlywayMigrationTests` | 2 | Flyway schema migration execution and database constraint validation. |
| `org.securecode.lab.ratelimit` | `RateLimitingIntegrationTests` | 25 | Sliding-window quotas (login/registration), concurrent permits, capacity saturation, and loopback limits. |
| `org.securecode.lab.registration` | `RegistrationIntegrationTests` | 19 | Form validation, mass-assignment immunity, duplicate username handling, and UTF-8 byte boundary checks. |
| `org.securecode.lab.repository` | `UserRepositoryTests` | 4 | JPA repository operations, unique constraints, and database queries. |
| `org.securecode.lab.security` | `DatabaseAuthenticationTests` | 5 | Form login, HTTP Basic, credential verification, and disabled user handling. |
| `org.securecode.lab.security` | `DeploymentSecurityHardeningTests` | 11 | Error information disclosure suppression, logout cookie deletion, and reverse-proxy trust validation. |
| `org.securecode.lab.security` | `RbacAuthorizationTests` | 9 | Role-based access control, URL boundary enforcement, and administrative path isolation. |
| `org.securecode.lab.security` | `SecurityBoundaryIntegrationTests` | 21 | Administrative path boundaries, cross-session CSRF, HTTP method tampering, malformed Basic auth, and session reuse. |
| `org.securecode.lab.security` | `SecurityExploitValidationTests` | 7 | HTTP parameter pollution, SQL injection probes, username casing/collisions, and XSS output escaping. |
| `org.securecode.lab.security` | `SessionAndBrowserSecurityTests` | 18 | CSRF protection, HSTS, logout cookie deletion, security headers, cookie flags, and session fixation. |
| `org.securecode.lab.service` | `PasswordPolicyServiceTests` | 12 | BCrypt 72 UTF-8 byte boundary unit tests, encoding delegation, and registration disparity rules. |
| **Total** | **14 Test Classes** | **155** | **Full Automated Regression Coverage** |

*Standard tests execute against an isolated in-memory H2 database (`securecode_test`), while `DevelopmentPersistenceTests` verifies restart persistence against an isolated temporary H2 file (`@TempDir`); all tests use PostgreSQL compatibility mode.*

---

## 14. Known Technical Limitations

1. **In-Memory Rate Limiting Scope:** The sliding-window rate limiter maintains tracking state in local JVM heap memory (`ConcurrentHashMap`). For multi-node horizontally scaled deployments, rate limiting must be backed by a distributed cache (such as Redis).
2. **H2 vs. Physical PostgreSQL Nuances:** Automated regression tests execute against H2 in PostgreSQL compatibility mode (in-memory for standard suites and a temporary file for restart verification). While this validates Flyway migrations and SQL constraints, physical connection pooling, transaction isolation, and lock contention must be verified on PostgreSQL 15+.
3. **Physical Reverse Proxy Network Verification:** Tomcat's `RemoteIpValve` configuration was verified via property loading and MockMvc socket simulation. Physical TCP packet inspection through external cloud load balancers was not performed in this local environment.
4. **TLS Termination Offloading:** The application expects TLS termination to occur at an upstream reverse proxy or load balancer. `Strict-Transport-Security` and `Secure` cookie attributes are configured accordingly.
5. **Side-Channel Timing Analysis:** While BCrypt hashing on nonexistent users is normalized by Spring Security's simulated password verification, physical nanosecond-level side-channel timing analysis was not performed.

### Potential Future Enhancements
- **Distributed Rate Limiting:** Externalize `RateLimiterService` state into a shared store (such as Redis) to enforce consistent per-IP quotas across horizontally scaled instances.
- **Live PostgreSQL Integration CI:** Run the `postgres-test` profile in an automated CI pipeline against an ephemeral PostgreSQL 15+ container (e.g., via Testcontainers) to complement H2 compatibility-mode tests.
- **Health & Readiness Endpoints:** Add restricted operational probes (such as Spring Boot Actuator health checks) for container orchestrators and reverse proxies.
- **Centralized Audit Shipping & Strict Styles CSP:** Forward `SecurityAuditLogger` events to a centralized SIEM and replace inline validation styles in Thymeleaf templates so `style-src 'unsafe-inline'` can be removed from the Content Security Policy.

---

## 15. Specialized Technical Documentation

For deeper architectural, operational, and testing specifications, refer to the specialized documentation in the [`docs/`](docs/) directory:

- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md):** Detailed architectural component designs, Spring Security filter chain order, and request sequence flows.
- **[docs/SECURITY.md](docs/SECURITY.md):** Security controls, threat modeling, CWE mappings, and vulnerability mitigations.
- **[docs/SETUP.md](docs/SETUP.md):** Step-by-step local environment setup, PostgreSQL configuration, and troubleshooting guide.
- **[docs/TESTING.md](docs/TESTING.md):** Comprehensive test catalog, regression testing instructions, and verification evidence.

---

## 16. Author & Project Information

**Author:** Ravindra Swami

**GitHub Profile:** https://github.com/Ravindra1412

**Repository:** https://github.com/Ravindra1412/SecureCode-Lab

### Copyright & Ownership Notice

Copyright (c) 2026 Ravindra Swami. All rights reserved.

SecureCode Lab is developed and maintained as an independent application-security engineering portfolio project. The project's original application code and project-specific materials are the intellectual property of the author, subject to the applicable rights of third-party components and reference-informed material.

Third-party frameworks, libraries, and dependencies remain subject to their respective licenses.

During development, the official Spring Security Samples repository was used as a technical reference. Applicable attribution and license notices for reference-informed material are retained in the repository.

### Portfolio Evaluation License

The project is publicly available for portfolio review and recruitment evaluation. Use of the author's original work is governed by the repository's `LICENSE` file.

For third-party attribution and dependency information, see `NOTICE`.
