# SecureCode Lab — Setup & Configuration Guide

This guide describes how to configure, run, and test SecureCode Lab locally and in production.

---

## 1. Prerequisites

### Java Development Kit (JDK)
SecureCode Lab requires **Java 23** or higher, configured with Gradle's Java Toolchain:
- Supported distributions: Eclipse Temurin, OpenJDK, Amazon Corretto, or BellSoft Liberica.
- Verify your installed Java version:

```bash
java -version
```

### Build Tool (Gradle Wrapper)
The repository includes the official Gradle 8.10.2 wrapper scripts (`gradlew` and `gradlew.bat`). A globally installed Gradle distribution is not required.

---

## 2. Environment Profiles Overview

SecureCode Lab provides three distinct Spring Boot runtime profiles:

| Profile | Target Environment | Database Engine | Seed Data | Cookie Security | Error Detail |
|---|---|---|---|---|---|
| `dev` | Local developer workstation | In-Memory H2 (PostgreSQL mode) | Auto-seeds `user`/`password` | `Secure=false` (HTTP) | Messages enabled, trace on-param |
| `test` | Automated testing (Default) | In-Memory H2 (PostgreSQL mode) | Clean isolated tables | `Secure=false` | Suppression enabled |
| `prod` | Realistic production deployment | External PostgreSQL 15+ | Disabled (No seeds) | `Secure=true` (HTTPS only) | Strict suppression (`never`) |

---

## 3. Local Development Mode (`dev`)

In development mode, the application runs against an isolated, in-memory H2 database running in PostgreSQL compatibility mode (`MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE`). Flyway runs migrations automatically on startup, and `DevelopmentDataInitializer` seeds an initial user (`user` / `password`).

### Starting the Application

**Linux / macOS:**
```bash
./gradlew bootRun --args='--spring.profiles.active=dev'
```

**Windows (PowerShell or Command Prompt):**
```powershell
.\gradlew.bat bootRun --args="--spring.profiles.active=dev"
```

### Accessing the Application
Once the application starts on port `8080`:
- **Landing Dashboard:** [http://localhost:8080/](http://localhost:8080/)
- **Registration Form:** [http://localhost:8080/register](http://localhost:8080/register)
- **Login Endpoint:** [http://localhost:8080/login](http://localhost:8080/login) (Credentials: `user` / `password`)
- **Admin Dashboard:** [http://localhost:8080/admin](http://localhost:8080/admin) (Restricted to `ROLE_ADMIN`)

---

## 4. Production Profile Configuration (`prod`)

In production mode, the application connects to a real PostgreSQL database, enforces HTTPS session cookies, enables Tomcat's native reverse-proxy valve, and strictly suppresses technical error details.

### Strict Environment Variables

The production configuration (`application-prod.properties`) uses strict zero-fallback placeholders (`${VAR_NAME}`). If any required variable is missing, Spring Boot aborts startup immediately to prevent running with insecure defaults:

| Environment Variable | Description | Example / Syntax |
|---|---|---|
| `SPRING_PROFILES_ACTIVE` | Activates production profile | `prod` |
| `SPRING_DATASOURCE_URL` | PostgreSQL JDBC connection URL | `jdbc:postgresql://postgres.internal:5432/securecode_db?sslmode=verify-full` |
| `SPRING_DATASOURCE_USERNAME` | Database username with least privilege | `app_user` |
| `SPRING_DATASOURCE_PASSWORD` | Strong database user password | `[REDACTED_SECRET]` |
| `FORWARDED_INTERNAL_PROXIES` | Java regex for trusted reverse proxy IPs | `127\\.0\\.0\\.1\|::1` or deployment-specific regex |

> [!IMPORTANT]
> **Reverse Proxy Trust Configuration:**
> Tomcat's `RemoteIpValve` expects a **Java regular expression** matching IP addresses, **NOT** CIDR slash notation (e.g. `10.0.0.0/24` is invalid).
> - Default value (if omitted): `127\\.0\\.0\\.1|::1` (trusts only a reverse proxy running on the local loopback, such as a co-located NGINX sidecar).
> - If deployed behind an internal cloud load balancer (e.g. AWS ALB or Kubernetes ingress), supply a tightly scoped regular expression matching only the proxy subnet (e.g., `10\\.0\\.1\\.\\d{1,3}`).
> - **Never** set this to match arbitrary untrusted networks (e.g. `.*`), as this allows external attackers to spoof client IPs and bypass rate limiting.

### Running in Production

**Linux / macOS:**
```bash
export SPRING_PROFILES_ACTIVE="prod"
export SPRING_DATASOURCE_URL="jdbc:postgresql://db-host:5432/securecode_db"
export SPRING_DATASOURCE_USERNAME="securecode_app"
export SPRING_DATASOURCE_PASSWORD="YourStrongDatabasePasswordHere"
export FORWARDED_INTERNAL_PROXIES="127\\.0\\.0\\.1|::1"

./gradlew bootRun
```

**Windows (PowerShell):**
```powershell
$env:SPRING_PROFILES_ACTIVE = "prod"
$env:SPRING_DATASOURCE_URL = "jdbc:postgresql://db-host:5432/securecode_db"
$env:SPRING_DATASOURCE_USERNAME = "securecode_app"
$env:SPRING_DATASOURCE_PASSWORD = "YourStrongDatabasePasswordHere"
$env:FORWARDED_INTERNAL_PROXIES = "127\\.0\\.0\\.1|::1"

.\gradlew.bat bootRun
```

---

## 5. Running Automated Tests

All tests execute against an isolated in-memory H2 database running in PostgreSQL compatibility mode:

**Run the Full Test Suite:**
```powershell
.\gradlew.bat test
```

**Force a Clean Re-run of All Tests:**
```powershell
.\gradlew.bat test --rerun-tasks
```

**Run a Specific Test Suite Class:**
```powershell
.\gradlew.bat test --tests "org.securecode.lab.ratelimit.RateLimitingIntegrationTests"
```

**View Test Reports:**
- HTML Summary Report: `build/reports/tests/test/index.html`
- XML Test Results: `build/test-results/test/TEST-*.xml`
