/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.audit;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Instant;

/**
 * Service managing security audit logging across the application.
 *
 * Emits structured key-value events to a dedicated SLF4J logger category
 * (org.securecode.lab.audit.SecurityAuditLogger) with strict log injection
 * neutralization (CWE-117) and zero sensitive credential leakage (CWE-532).
 */
@Service
public class SecurityAuditService {

    public static final String AUDIT_LOGGER_NAME = "org.securecode.lab.audit.SecurityAuditLogger";
    private static final Logger auditLogger = LoggerFactory.getLogger(AUDIT_LOGGER_NAME);
    private static final int MAX_FIELD_LENGTH = 50;

    /**
     * Sanitizes untrusted strings to prevent Log Injection (CRLF / delimiter injection).
     * Replaces control characters, truncates before escaping, and escapes quotes/backslashes.
     */
    public String sanitize(String input) {
        if (input == null) {
            return "[NONE]";
        }

        // 1. Neutralize CRLF, Tab, and all ASCII control characters
        String clean = input.replaceAll("[\\r\\n\\t\\p{Cntrl}]", "_").trim();
        if (clean.isEmpty()) {
            return "[EMPTY]";
        }

        // 2. Truncate before escaping to guarantee truncation cannot cut an escape sequence
        boolean truncated = false;
        if (clean.length() > MAX_FIELD_LENGTH) {
            clean = clean.substring(0, MAX_FIELD_LENGTH);
            truncated = true;
        }

        // 3. Escape backslashes first, then double quotes to preserve string boundaries
        clean = clean.replace("\\", "\\\\").replace("\"", "\\\"");

        if (truncated) {
            clean += "...[TRUNCATED]";
        }
        return clean;
    }

    public void logLoginSuccess(String username, String roles, String clientIp, String authType) {
        try {
            auditLogger.info("[SECURITY_AUDIT] timestamp=\"{}\" event=\"LOGIN_SUCCESS\" username=\"{}\" roles=\"{}\" client_ip=\"{}\" auth_type=\"{}\" status=\"SUCCESS\"",
                    Instant.now(), sanitize(username), sanitize(roles), sanitize(clientIp), sanitize(authType));
        } catch (Exception ex) {
            System.err.println("ALERT: Security audit logging failed for LOGIN_SUCCESS: " + ex.getClass().getSimpleName());
        }
    }

    public void logLoginFailure(String attemptedUsername, String clientIp, String failureReason) {
        try {
            auditLogger.warn("[SECURITY_AUDIT] timestamp=\"{}\" event=\"LOGIN_FAILURE\" attempted_username=\"{}\" client_ip=\"{}\" failure_reason=\"{}\" status=\"FAILURE\"",
                    Instant.now(), sanitize(attemptedUsername), sanitize(clientIp), sanitize(failureReason));
        } catch (Exception ex) {
            System.err.println("ALERT: Security audit logging failed for LOGIN_FAILURE: " + ex.getClass().getSimpleName());
        }
    }

    public void logRegistrationSuccess(String username, String assignedRole, String clientIp) {
        try {
            auditLogger.info("[SECURITY_AUDIT] timestamp=\"{}\" event=\"REGISTRATION_SUCCESS\" username=\"{}\" assigned_role=\"{}\" client_ip=\"{}\" status=\"SUCCESS\"",
                    Instant.now(), sanitize(username), sanitize(assignedRole), sanitize(clientIp));
        } catch (Exception ex) {
            System.err.println("ALERT: Security audit logging failed for REGISTRATION_SUCCESS: " + ex.getClass().getSimpleName());
        }
    }

    public void logRegistrationFailure(String attemptedUsername, String clientIp, String failureReason) {
        try {
            auditLogger.warn("[SECURITY_AUDIT] timestamp=\"{}\" event=\"REGISTRATION_FAILURE\" attempted_username=\"{}\" client_ip=\"{}\" failure_reason=\"{}\" status=\"FAILURE\"",
                    Instant.now(), sanitize(attemptedUsername), sanitize(clientIp), sanitize(failureReason));
        } catch (Exception ex) {
            System.err.println("ALERT: Security audit logging failed for REGISTRATION_FAILURE: " + ex.getClass().getSimpleName());
        }
    }

    public void logAccessDenied(String username, String assignedRoles, String requestedUri, String httpMethod, String clientIp) {
        try {
            auditLogger.warn("[SECURITY_AUDIT] timestamp=\"{}\" event=\"ACCESS_DENIED\" username=\"{}\" assigned_roles=\"{}\" requested_uri=\"{}\" http_method=\"{}\" client_ip=\"{}\" status=\"DENIED\"",
                    Instant.now(), sanitize(username), sanitize(assignedRoles), sanitize(requestedUri), sanitize(httpMethod), sanitize(clientIp));
        } catch (Exception ex) {
            System.err.println("ALERT: Security audit logging failed for ACCESS_DENIED: " + ex.getClass().getSimpleName());
        }
    }

    public void logAdminConsoleAccess(String username, String assignedRole, String requestedUri, String clientIp) {
        try {
            auditLogger.info("[SECURITY_AUDIT] timestamp=\"{}\" event=\"ADMIN_CONSOLE_ACCESS\" username=\"{}\" assigned_role=\"{}\" requested_uri=\"{}\" client_ip=\"{}\" status=\"ALLOWED\"",
                    Instant.now(), sanitize(username), sanitize(assignedRole), sanitize(requestedUri), sanitize(clientIp));
        } catch (Exception ex) {
            System.err.println("ALERT: Security audit logging failed for ADMIN_CONSOLE_ACCESS: " + ex.getClass().getSimpleName());
        }
    }

    public void logLoginThrottled(String clientIp, String authType) {
        try {
            auditLogger.warn("[SECURITY_AUDIT] timestamp=\"{}\" event=\"LOGIN_THROTTLED\" client_ip=\"{}\" auth_type=\"{}\" status=\"BLOCKED\"",
                    Instant.now(), sanitize(clientIp), sanitize(authType));
        } catch (Exception ex) {
            System.err.println("ALERT: Security audit logging failed for LOGIN_THROTTLED: " + ex.getClass().getSimpleName());
        }
    }

    public void logRegistrationThrottled(String clientIp) {
        try {
            auditLogger.warn("[SECURITY_AUDIT] timestamp=\"{}\" event=\"REGISTRATION_THROTTLED\" client_ip=\"{}\" status=\"BLOCKED\"",
                    Instant.now(), sanitize(clientIp));
        } catch (Exception ex) {
            System.err.println("ALERT: Security audit logging failed for REGISTRATION_THROTTLED: " + ex.getClass().getSimpleName());
        }
    }

    public void logRateLimitCapacityExhausted() {
        try {
            auditLogger.warn("[SECURITY_AUDIT] timestamp=\"{}\" event=\"RATE_LIMITER_CAPACITY_EXHAUSTED\" status=\"BLOCKED\"",
                    Instant.now());
        } catch (Exception ex) {
            System.err.println("ALERT: Security audit logging failed for RATE_LIMITER_CAPACITY_EXHAUSTED: " + ex.getClass().getSimpleName());
        }
    }

}
