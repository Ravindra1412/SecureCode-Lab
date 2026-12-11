# SecureCode Lab — System Architecture & Component Design

This document details the architectural components, request lifecycles, and security subsystems of SecureCode Lab.

---

## 1. High-Level Component Overview

SecureCode Lab is organized into decoupled layers following standard Spring Boot enterprise patterns: web presentation (Thymeleaf & controllers), security filter chain, business domain services, persistence repository, and synchronous event-driven security auditing.

```mermaid
graph TD
    Client["Client (Browser / API)"] --> ReverseProxy["Reverse Proxy / Ingress (e.g. NGINX, ALB)"]
    ReverseProxy --> FilterChain["Spring Security Filter Chain"]
    
    subgraph Security Layer
        FilterChain --> HeaderWriterFilter["HeaderWriterFilter (CSP, XFO, HSTS, Referrer)"]
        HeaderWriterFilter --> CsrfFilter["CsrfFilter (Spring Security)"]
        CsrfFilter --> RateLimitingFilter["RateLimitingFilter (Custom)"]
        RateLimitingFilter --> RateLimiterService["RateLimiterService (In-Memory Sliding Window)"]
        RateLimitingFilter --> AuthFilter["UsernamePasswordAuthenticationFilter / BasicAuthFilter"]
        AuthFilter --> AuthProvider["DaoAuthenticationProvider"]
        AuthProvider --> DatabaseUserDetailsService["DatabaseUserDetailsService"]
        AuthProvider --> PasswordEncoder["DelegatingPasswordEncoder (BCrypt)"]
        AuthFilter --> AuthorizationFilter["AuthorizationFilter (RBAC)"]
    end

    subgraph Application & Business Layer
        AuthorizationFilter --> DispatcherServlet["Spring MVC DispatcherServlet"]
        DispatcherServlet --> RegistrationController["RegistrationController (/register)"]
        DispatcherServlet --> HomeController["HomeController (/)"]
        DispatcherServlet --> AdminController["AdminController (/admin)"]
        RegistrationController --> RegistrationService["RegistrationService"]
        RegistrationService --> PasswordPolicyService["PasswordPolicyService (72-byte UTF-8 Check)"]
        PasswordPolicyService --> PasswordEncoder
    end

    subgraph Data & Audit Layer
        RegistrationService --> UserRepository["UserRepository (Spring Data JPA)"]
        DatabaseUserDetailsService --> UserRepository
        UserRepository --> Database[("PostgreSQL / H2 Database (app_users)")]
        AuthProvider -.->|Auth Events| AuthAuditListener["AuthenticationAuditListener"]
        AuthAuditListener --> SecurityAuditService["SecurityAuditService (CRLF Neutralized)"]
        AuthorizationFilter -.->|Access Denied| AuditAccessDeniedHandler["AuditAccessDeniedHandler"]
        AuditAccessDeniedHandler --> SecurityAuditService
        SecurityAuditService --> AuditLogger["SLF4J Logger (SecurityAuditLogger)"]
    end
```

---

## 2. Spring Security Filter Chain & Request Lifecycle

### Actual Filter Chain Placement vs. Conceptual Flow
Spring Security processes requests through a deterministic chain of filters. In SecureCode Lab, the custom `RateLimitingFilter` is explicitly inserted **before** `UsernamePasswordAuthenticationFilter`, which places it **after** `HeaderWriterFilter` and `CsrfFilter`.

```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant HWF as HeaderWriterFilter
    participant CSRF as CsrfFilter
    participant RLF as RateLimitingFilter
    participant UPAF as UsernamePasswordAuthenticationFilter
    participant BAF as BasicAuthenticationFilter
    participant AF as AuthorizationFilter
    participant MVC as DispatcherServlet / Controller

    Client->>HWF: HTTP Request (e.g., POST /login)
    Note over HWF: Attaches CSP, Referrer-Policy, XFO, nosniff, HSTS, Cache-Control.
    HWF->>CSRF: Continue chain
    Note over CSRF: Validates _csrf token for state-changing requests.
    alt Invalid / Missing CSRF (403)
        CSRF-->>Client: HTTP 403 Forbidden (Quota Not Consumed)
    else Valid CSRF or Safe Method
        CSRF->>RLF: Continue chain
        Note over RLF: Acquires TrackerLease.<br/>Checks sliding-window limit & in-flight permits.
        alt Rate Limit Exceeded (429)
            RLF-->>Client: HTTP 429 Too Many Requests (Retry-After header)
        else Admitted
            RLF->>UPAF: Continue chain
            Note over UPAF: If POST /login, extracts credentials and invokes Provider.
            UPAF->>BAF: Continue chain
            Note over BAF: If Authorization: Basic header, extracts credentials.
            BAF->>AF: Continue chain
            Note over AF: Evaluates URL authorization rules (ROLE_USER, ROLE_ADMIN, permitAll).
            alt Access Denied (403)
                AF-->>Client: AuditAccessDeniedHandler -> HTTP 403 Forbidden
            else Authorized
                AF->>MVC: Dispatch to target controller
                MVC-->>Client: Rendered View (HTML) or Response Data
            end
        end
    end
```

### Key Differences Between Standard Spring Security and SecureCode Lab
1. **Pre-Authentication Abuse Defense:** Standard Spring Security executes authentication directly. SecureCode Lab intercepts requests before credential evaluation to prevent brute-force attacks and CPU exhaustion from expensive BCrypt hashing.
2. **Synchronous Failure Feedback:** The `RateLimitingFilter` binds the client IP to a thread-local variable during request execution, allowing `AuthenticationAuditListener` to accurately attribute failed login events to the client's rate-limiting tracker.

---

## 3. User Registration & Password Encoding Flow

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Controller as RegistrationController
    participant Validator as Jakarta Bean Validation
    participant Service as RegistrationService
    participant Policy as PasswordPolicyService
    participant Repo as UserRepository
    participant DB as PostgreSQL / H2

    User->>Controller: POST /register (username, password, confirmPassword, _csrf)
    Controller->>Validator: Validate DTO constraints (@Pattern, @Size)
    alt Validation Errors (Length, Characters)
        Validator-->>Controller: Field Errors
        Note over Controller: Wipes password fields from form & BindingResult.
        Controller-->>User: Re-renders register.html with error indicators
    else Validation Succeeded
        Controller->>Service: registerUser(form)
        Service->>Policy: validateRegistrationPolicy(username, password, confirmPassword)
        Note over Policy: 1. Confirm passwords match.<br/>2. Disparity check (password != username).<br/>3. UTF-8 byte boundary check (<= 72 bytes).
        alt Policy Violation (> 72 UTF-8 bytes, mismatch)
            Policy-->>Service: PasswordPolicyException
            Service-->>Controller: Propagate Exception
            Note over Controller: Wipes password fields.<br/>Emits REGISTRATION_FAILURE audit event.
            Controller-->>User: Re-renders register.html with policy error message
        else Policy Passed
            Service->>Repo: findByUsername(username)
            alt Username Already Taken (Pre-check)
                Repo-->>Service: UserEntity Present
                Service-->>Controller: DuplicateUsernameException
                Controller-->>User: Re-renders register.html ("Username is already taken.")
            else Username Available
                Service->>Policy: encode(password)
                Policy->>Policy: BCrypt hashing (strength 10)
                Policy-->>Service: Hash string (e.g. {bcrypt}$2a$10$...)
                Service->>Repo: save(newUser with ROLE_USER, enabled=true)
                Repo->>DB: INSERT INTO app_users (...)
                alt Concurrent Collision (DB Race Condition)
                    DB-->>Repo: Unique Constraint Violation (uk_app_users_username)
                    Repo-->>Service: DataIntegrityViolationException
                    Service-->>Controller: DuplicateUsernameException
                    Controller-->>User: Re-renders register.html ("Username is already taken.")
                else Persistence Succeeded
                    DB-->>Repo: Saved UserEntity
                    Repo-->>Service: UserEntity
                    Service-->>Controller: UserEntity
                    Note over Controller: Emits REGISTRATION_SUCCESS audit event.
                    Controller-->>User: 302 Redirect to /login
                end
            end
        end
    end
```

---

## 4. Authentication & Login Lifecycle

SecureCode Lab supports both Form Login and HTTP Basic authentication:

```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant AuthFilter as UsernamePasswordAuthFilter
    participant Provider as DaoAuthenticationProvider
    participant DetailsService as DatabaseUserDetailsService
    participant Repo as UserRepository
    participant Encoder as PasswordEncoder (BCrypt)
    participant Listener as AuthenticationAuditListener
    participant Audit as SecurityAuditService

    Client->>AuthFilter: POST /login (username, password)
    AuthFilter->>Provider: authenticate(UsernamePasswordAuthenticationToken)
    Provider->>DetailsService: loadUserByUsername(username)
    DetailsService->>Repo: findByUsername(username)
    alt Username Not Found
        Repo-->>DetailsService: Optional.empty()
        DetailsService-->>Provider: UsernameNotFoundException
        Note over Provider: hideUserNotFoundExceptions = true.<br/>Re-throws BadCredentialsException.
    else User Exists
        Repo-->>DetailsService: UserEntity
        DetailsService-->>Provider: UserDetails (username, password hash, roles, enabled)
    end
    
    Provider->>Encoder: matches(rawPassword, encodedHash)
    alt Password Mismatch or User Not Found
        Encoder-->>Provider: false
        Provider-->>AuthFilter: BadCredentialsException
        AuthFilter->>Listener: publishEvent(AuthenticationFailureBadCredentialsEvent)
        Listener->>Audit: logLoginFailure(username, clientIp, "BAD_CREDENTIALS")
        AuthFilter-->>Client: 302 Redirect to /login?error
    else Password Matches
        Encoder-->>Provider: true
        Provider-->>AuthFilter: Fully Authenticated Authentication object
        Note over AuthFilter: Session fixation defense rotates session ID (changeSessionId).
        AuthFilter->>Listener: publishEvent(AuthenticationSuccessEvent)
        Listener->>Audit: logLoginSuccess(username, roles, clientIp, authType)
        AuthFilter-->>Client: 302 Redirect to / (Home Dashboard)
    end
```

---

## 5. Role-Based Access Control (RBAC) Flow

Authorization boundaries are evaluated by Spring Security's `AuthorizationFilter` before requests enter controller methods:

```mermaid
flowchart TD
    Req["Incoming Request"] --> MatchURL{"Match Request URI"}
    
    MatchURL -- "/register", "/error" --> PermitAll["permitAll() -> Access Granted (200 OK)"]
    
    MatchURL -- "/admin", "/admin/**" --> CheckAuth{"Is Authenticated?"}
    CheckAuth -- No --> AuthChallenge{"Request Type?"}
    AuthChallenge -- HTML Browser Request --> RedirLogin["302 Redirect to /login"]
    AuthChallenge -- JSON / API Request --> Basic401["401 Unauthorized (Basic Challenge)"]
    
    CheckAuth -- Yes --> CheckAdminRole{"Has ROLE_ADMIN?"}
    CheckAdminRole -- Yes --> AllowAdmin["Access Granted -> Render admin.html (200 OK)"]
    CheckAdminRole -- No --> DenyAdmin["Access Denied (403 Forbidden)"]
    DenyAdmin --> AuditDenied["AuditAccessDeniedHandler emits ACCESS_DENIED log"]
    
    MatchURL -- "Any Other URL (/)" --> CheckAnyAuth{"Is Authenticated?"}
    CheckAnyAuth -- No --> RedirLogin
    CheckAnyAuth -- Yes --> AllowHome["Access Granted -> Render index.html (200 OK)"]
```

---

## 6. Rate Limiter Memory & Concurrency Architecture

The `RateLimiterService` uses bounded in-memory concurrent data structures designed to prevent resource exhaustion:

```mermaid
graph LR
    subgraph RateLimiterService
        TrackerMap["ConcurrentHashMap<String, PerIpSecurityTracker><br/>(Max Capacity: 10,000 Entries)"]
        CapacityLock["capacityLock (Monitor for Eviction & Insertion)"]
    end
    
    subgraph PerIpSecurityTracker
        FailQueue["ArrayDeque<Long> loginFailures (Max 5)"]
        RegQueue["ArrayDeque<Long> registrationSubmissions (Max 3)"]
        InFlightPermits["inFlightAuthPermits (Max 5 - unexpiredFailures)"]
        ActiveLeases["activeLeases (Protects tracker during request)"]
    end
    
    TrackerMap -->|Key: Client IP| PerIpSecurityTracker
    CapacityLock -.->|Guards Purge Sweep| TrackerMap
```

### Rate Limiter Invariant Guarantees
- **Bounded Heap Consumption:** The map size cannot exceed `10,000` distinct IPs under concurrent multi-threaded requests.
- **Eviction Immunity:** An IP tracker with active HTTP requests currently being processed (`activeLeases > 0`) is immune from eviction sweeps.
- **Dynamic Sliding Window:** Old failures and registration timestamps expire continuously based on UTC millisecond clocks, avoiding sudden burst allowances common in fixed-window algorithms.

---

## 7. Security Audit Subsystem

Security events are emitted synchronously via Spring's `ApplicationEventPublisher` (captured by `AuthenticationAuditListener`) or invoked directly from filter interceptors and handlers:

```mermaid
sequenceDiagram
    autonumber
    participant Source as Security Component (Filter, Listener, Handler)
    participant SAS as SecurityAuditService
    participant Sanitize as sanitize() Method
    participant Log as Logger (org.securecode.lab.audit.SecurityAuditLogger)

    Source->>SAS: logLoginFailure(rawUsername, rawIp, "BAD_CREDENTIALS")
    SAS->>Sanitize: sanitize(rawUsername)
    Note over Sanitize: 1. Replace [\r\n\t\p{Cntrl}] with _<br/>2. Truncate to 50 characters<br/>3. Escape backslashes and quotes
    Sanitize-->>SAS: cleanUsername
    SAS->>Sanitize: sanitize(rawIp)
    Sanitize-->>SAS: cleanIp
    SAS->>Log: info / warn [SECURITY_AUDIT] timestamp="..." event="..." ...
```

---

## 8. Database Schema & Flyway Migration

The database schema is versioned using Flyway in `src/main/resources/db/migration/V1__create_users_table.sql`:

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

### Design Decisions
- **`uk_app_users_username` Unique Constraint:** Enforces uniqueness at the database engine level, preventing duplicate registrations under race conditions.
- **ANSI SQL Case-Sensitivity:** Under standard PostgreSQL and H2 PostgreSQL mode, `VARCHAR` comparisons and unique constraints are case-sensitive. `casinguser` and `CasingUser` are treated as distinct identities.
- **Fixed Role Format:** Roles are stored with or without `ROLE_` prefix; `DatabaseUserDetailsService` normalizes them to guarantee Spring Security compatibility.
