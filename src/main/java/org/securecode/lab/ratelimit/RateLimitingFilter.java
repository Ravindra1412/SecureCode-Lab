/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.ratelimit;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.securecode.lab.audit.SecurityAuditService;
import org.springframework.http.HttpHeaders;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Security filter enforcing rate limits on authentication and registration endpoints.
 *
 * Positioned in the Spring Security filter chain immediately before
 * UsernamePasswordAuthenticationFilter (and thus before BasicAuthenticationFilter).
 *
 * Guaranteed properties:
 * 1. Form Login POST /login takes strict precedence over HTTP Basic headers.
 * 2. Permits are acquired before downstream authentication and released exactly once in finally.
 * 3. Client IP is bound to ThreadLocal for synchronous audit listener failure recording and cleared in finally.
 * 4. Quota for POST /register is consumed before MVC binding, validation, or BCrypt hashing.
 * 5. Not annotated with @Component to prevent duplicate registration by Spring Boot.
 */
public class RateLimitingFilter extends OncePerRequestFilter {

    private final RateLimiterService rateLimiterService;
    private final SecurityAuditService securityAuditService;

    public RateLimitingFilter(RateLimiterService rateLimiterService, SecurityAuditService securityAuditService) {
        this.rateLimiterService = rateLimiterService;
        this.securityAuditService = securityAuditService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        String method = request.getMethod();
        String uri = request.getRequestURI();
        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);

        boolean isFormLogin = "POST".equalsIgnoreCase(method) && "/login".equals(uri);
        boolean isBasicAuth = !isFormLogin && authHeader != null && authHeader.regionMatches(true, 0, "Basic ", 0, 6);
        boolean isRegistration = "POST".equalsIgnoreCase(method) && "/register".equals(uri);

        // 1. Bypass rate limiter for unmonitored requests
        if (!isFormLogin && !isBasicAuth && !isRegistration) {
            filterChain.doFilter(request, response);
            return;
        }

        String clientIp = (request.getRemoteAddr() != null && !request.getRemoteAddr().isBlank())
                ? request.getRemoteAddr()
                : "[UNKNOWN_IP]";

        // 2. Handle Registration Rate Limiting (Quota consumed before MVC validation & BCrypt)
        if (isRegistration) {
            handleRegistration(clientIp, request, response, filterChain);
            return;
        }

        // 3. Handle Authentication Rate Limiting (Form Login & HTTP Basic)
        String authType = isBasicAuth ? "HTTP_BASIC" : "FORM_LOGIN";
        handleAuthentication(clientIp, authType, request, response, filterChain);
    }

    private void handleRegistration(String clientIp, HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        RateLimiterService.TrackerLease lease = rateLimiterService.acquireLease(clientIp);
        if (lease == null) {
            handleCapacityExhaustion(response);
            return;
        }

        try (lease) {
            long now = rateLimiterService.getClock().millis();
            long windowStart = now - RateLimiterService.REG_WINDOW_MILLIS;
            RateLimiterService.RegistrationResult regResult =
                    lease.tryConsumeRegistration(now, windowStart, RateLimiterService.REG_WINDOW_MILLIS);

            if (!regResult.isAllowed()) {
                securityAuditService.logRegistrationThrottled(clientIp);
                response.setStatus(429);
                response.setHeader(HttpHeaders.RETRY_AFTER, String.valueOf(regResult.getRetryAfterSeconds()));
                response.setContentType("text/plain;charset=UTF-8");
                response.getWriter().write("Too Many Requests: Registration rate limit exceeded. Retry after "
                        + regResult.getRetryAfterSeconds() + " seconds.");
                return;
            }

            filterChain.doFilter(request, response);
        }
    }

    private void handleAuthentication(String clientIp, String authType, HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        RateLimiterService.TrackerLease lease = rateLimiterService.acquireLease(clientIp);
        if (lease == null) {
            handleCapacityExhaustion(response);
            return;
        }

        try (lease) {
            long now = rateLimiterService.getClock().millis();
            long windowStart = now - RateLimiterService.LOGIN_WINDOW_MILLIS;
            RateLimiterService.PermitResult permitResult =
                    lease.tryAcquireAuthPermit(now, windowStart, RateLimiterService.LOGIN_WINDOW_MILLIS);

            if (!permitResult.isAcquired()) {
                securityAuditService.logLoginThrottled(clientIp, authType);
                response.setStatus(429);
                response.setHeader(HttpHeaders.RETRY_AFTER, String.valueOf(permitResult.getRetryAfterSeconds()));
                response.setContentType("text/plain;charset=UTF-8");
                response.getWriter().write("Too Many Requests: Authentication rate limit exceeded. Retry after "
                        + permitResult.getRetryAfterSeconds() + " seconds.");
                return;
            }

            try {
                RateLimiterService.setCurrentClientIp(clientIp);
                filterChain.doFilter(request, response);
            } finally {
                RateLimiterService.clearCurrentClientIp();
                lease.releaseAuthPermit();
            }
        }
    }

    private void handleCapacityExhaustion(HttpServletResponse response) throws IOException {
        if (rateLimiterService.shouldAuditCapacityExhaustion()) {
            securityAuditService.logRateLimitCapacityExhausted();
        }
        response.setStatus(429);
        response.setHeader(HttpHeaders.RETRY_AFTER, "5");
        response.setContentType("text/plain;charset=UTF-8");
        response.getWriter().write("Too Many Requests: Rate limiter capacity temporarily saturated. Retry after 5 seconds.");
    }
}
