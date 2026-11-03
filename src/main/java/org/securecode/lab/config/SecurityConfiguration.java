/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.config;

import org.securecode.lab.audit.AuditAccessDeniedHandler;
import org.securecode.lab.audit.SecurityAuditService;
import org.securecode.lab.ratelimit.RateLimiterService;
import org.securecode.lab.ratelimit.RateLimitingFilter;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationEventPublisher;
import org.springframework.security.authentication.DefaultAuthenticationEventPublisher;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy;

/**
 * Primary security configuration for the SecureCode Lab application.
 *
 * Configures the Spring Security filter chain enforcing defense-in-depth protections:
 * 1. Sliding-window rate limiting positioned prior to credential authentication.
 * 2. Role-Based Access Control isolating administrative pathways (/admin/**) from standard users.
 * 3. Public access boundaries for registration (/register) and error dispatching (/error).
 * 4. Multi-mechanism authentication supporting both Form Login and HTTP Basic.
 * 5. Structured security auditing on authorization failures via AuditAccessDeniedHandler.
 * 6. Hardened HTTP response headers including strict Content-Security-Policy (CSP) and Referrer-Policy.
 * 7. Session fixation defense and synchronizer token CSRF protection across state-changing endpoints.
 */
@Configuration
@EnableWebSecurity
public class SecurityConfiguration {

    private static final String POLICY_CONTENT_SECURITY =
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
            "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

    /**
     * Builds and configures the core SecurityFilterChain for all HTTP requests.
     *
     * @param http HttpSecurity configuration builder
     * @param auditAccessDeniedHandler handler emitting structured audit logs on 403 Forbidden events
     * @param rateLimiterService sliding-window tracker evaluating request frequencies
     * @param securityAuditService service for recording rate-limit abuse events
     * @return configured SecurityFilterChain instance
     * @throws Exception if a filter chain configuration error occurs
     */
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http,
                                                   AuditAccessDeniedHandler auditAccessDeniedHandler,
                                                   RateLimiterService rateLimiterService,
                                                   SecurityAuditService securityAuditService) throws Exception {

        RateLimitingFilter rateLimitingFilter = new RateLimitingFilter(rateLimiterService, securityAuditService);

        http
            // 1. Abuse defense: intercept authentication & registration attempts before processing
            .addFilterBefore(rateLimitingFilter, UsernamePasswordAuthenticationFilter.class)

            // 2. Request authorization boundaries
            .authorizeHttpRequests(authorize -> authorize
                .requestMatchers("/register", "/error").permitAll()
                .requestMatchers("/admin", "/admin/**").hasRole("ADMIN")
                .anyRequest().authenticated()
            )

            // 3. Structured audit logging for authorization rejections (403 Forbidden)
            .exceptionHandling(exceptions -> exceptions
                .accessDeniedHandler(auditAccessDeniedHandler)
            )

            // 4. Hardened browser security headers
            .headers(headers -> headers
                .contentSecurityPolicy(csp -> csp.policyDirectives(POLICY_CONTENT_SECURITY))
                .referrerPolicy(referrer -> referrer.policy(ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN))
            )

            // 5. Session fixation defense (rotates session identifier upon authentication)
            .sessionManagement(session -> session
                .sessionFixation(sessionFixation -> sessionFixation.changeSessionId())
            )

            // 6. Explicit logout handling: invalidate session, clear context, and remove JSESSIONID cookie
            .logout(logout -> logout
                .logoutUrl("/logout")
                .logoutSuccessUrl("/login?logout")
                .invalidateHttpSession(true)
                .clearAuthentication(true)
                .deleteCookies("JSESSIONID")
            )

            // 7. Multi-mechanism authentication support
            .httpBasic(Customizer.withDefaults())
            .formLogin(Customizer.withDefaults());

        return http.build();
    }

    /**
     * Publishes Spring Security authentication success and failure events
     * to the Spring ApplicationContext for structured security audit logging.
     *
     * @param applicationEventPublisher Spring application event publisher
     * @return AuthenticationEventPublisher delegating events to Spring context listeners
     */
    @Bean
    public AuthenticationEventPublisher authenticationEventPublisher(ApplicationEventPublisher applicationEventPublisher) {
        return new DefaultAuthenticationEventPublisher(applicationEventPublisher);
    }

    /**
     * Managed PasswordEncoder bean using Spring Security's DelegatingPasswordEncoder.
     * Defaults to BCrypt (work factor 10) while supporting prefix-based hash migration.
     *
     * @return delegating PasswordEncoder instance
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

}
