/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.audit;

import jakarta.servlet.http.HttpServletRequest;
import org.securecode.lab.ratelimit.RateLimiterService;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.authentication.WebAuthenticationDetails;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.stream.Collectors;

/**
 * Event listener capturing Spring Security authentication success and failure events.
 *
 * Listens strictly to AuthenticationSuccessEvent (avoiding duplicate InteractiveAuthenticationSuccessEvent)
 * and AbstractAuthenticationFailureEvent to audit both Form Login and HTTP Basic authentications.
 */
@Component
public class AuthenticationAuditListener {

    private final SecurityAuditService securityAuditService;
    private final RateLimiterService rateLimiterService;

    public AuthenticationAuditListener(SecurityAuditService securityAuditService, RateLimiterService rateLimiterService) {
        this.securityAuditService = securityAuditService;
        this.rateLimiterService = rateLimiterService;
    }

    @EventListener
    public void onAuthenticationSuccess(AuthenticationSuccessEvent event) {
        Authentication auth = event.getAuthentication();
        String username = auth.getName();
        String roles = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.joining(","));
        String clientIp = extractClientIp(auth);
        String authType = determineAuthType();

        securityAuditService.logLoginSuccess(username, roles, clientIp, authType);
    }

    @EventListener
    public void onAuthenticationFailure(AbstractAuthenticationFailureEvent event) {
        Authentication auth = event.getAuthentication();
        String attemptedUsername = (auth != null && auth.getName() != null) ? auth.getName() : "[UNKNOWN]";

        // 1. Primary: thread-bound client IP from RateLimitingFilter
        String clientIp = RateLimiterService.getCurrentClientIp();

        // 2. Fallback: WebAuthenticationDetails or RequestContextHolder
        if (clientIp == null || clientIp.isBlank()) {
            clientIp = (auth != null) ? extractClientIp(auth) : "[UNKNOWN]";
        }

        // Record failure into RateLimiterService strictly before audit event
        if (!"[UNKNOWN]".equals(clientIp) && !"[UNKNOWN_IP]".equals(clientIp)) {
            rateLimiterService.recordLoginFailure(clientIp);
        }

        String failureReason = determineFailureReason(event.getException());
        securityAuditService.logLoginFailure(attemptedUsername, clientIp, failureReason);
    }

    private String extractClientIp(Authentication auth) {
        if (auth.getDetails() instanceof WebAuthenticationDetails webDetails) {
            String remoteAddress = webDetails.getRemoteAddress();
            if (remoteAddress != null && !remoteAddress.isBlank()) {
                return remoteAddress;
            }
        }
        ServletRequestAttributes attributes = (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
        if (attributes != null) {
            HttpServletRequest request = attributes.getRequest();
            String remoteAddr = request.getRemoteAddr();
            if (remoteAddr != null && !remoteAddr.isBlank()) {
                return remoteAddr;
            }
        }
        return "[UNKNOWN_IP]";
    }

    private String determineAuthType() {
        ServletRequestAttributes attributes = (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
        if (attributes != null) {
            HttpServletRequest request = attributes.getRequest();
            String authHeader = request.getHeader("Authorization");
            if (authHeader != null && authHeader.regionMatches(true, 0, "Basic ", 0, 6)) {
                return "HTTP_BASIC";
            }
            String uri = request.getRequestURI();
            if (uri != null && uri.contains("/login")) {
                return "FORM_LOGIN";
            }
        }
        return "PASSWORD_AUTH";
    }

    private String determineFailureReason(AuthenticationException exception) {
        if (exception instanceof DisabledException) {
            return "ACCOUNT_DISABLED";
        }
        if (exception instanceof LockedException) {
            return "ACCOUNT_LOCKED";
        }
        return "BAD_CREDENTIALS";
    }

}
