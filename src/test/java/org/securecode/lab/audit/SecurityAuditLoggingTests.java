/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.audit;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.securecode.lab.entity.UserEntity;
import org.securecode.lab.ratelimit.RateLimiterService;
import org.securecode.lab.repository.UserRepository;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

/**
 * Stage 7 Security Audit Logging Integration Tests.
 *
 * Verifies all six security audit events, CRLF/delimiter injection defenses,
 * strict single-event deduplication across Form Login and HTTP Basic,
 * unauthenticated challenge preservation, and zero sensitive credential leakage.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class SecurityAuditLoggingTests {

    private static final String TEST_USER = "audit_user";
    private static final String TEST_ADMIN = "audit_admin";
    private static final String TEST_DISABLED = "audit_disabled";
    private static final String RAW_PASSWORD = "ValidP@ssword123!";
    private static final String RAW_WRONG_PASSWORD = "WrongPassword999!";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private SecurityAuditService securityAuditService;

    @Autowired(required = false)
    private RateLimiterService rateLimiterService;

    private ListAppender<ILoggingEvent> testAppender;
    private Logger auditLogger;

    @BeforeEach
    void setUp() {
        if (rateLimiterService != null) {
            rateLimiterService.reset();
        }
        LoggerContext context = (LoggerContext) LoggerFactory.getILoggerFactory();
        auditLogger = (Logger) LoggerFactory.getLogger(SecurityAuditService.AUDIT_LOGGER_NAME);
        testAppender = new ListAppender<>();
        testAppender.setContext(context);
        testAppender.start();
        auditLogger.addAppender(testAppender);

        if (userRepository.findByUsername(TEST_USER).isEmpty()) {
            userRepository.save(new UserEntity(
                    TEST_USER,
                    passwordEncoder.encode(RAW_PASSWORD),
                    "ROLE_USER",
                    true
            ));
        }

        if (userRepository.findByUsername(TEST_ADMIN).isEmpty()) {
            userRepository.save(new UserEntity(
                    TEST_ADMIN,
                    passwordEncoder.encode(RAW_PASSWORD),
                    "ROLE_ADMIN",
                    true
            ));
        }

        if (userRepository.findByUsername(TEST_DISABLED).isEmpty()) {
            userRepository.save(new UserEntity(
                    TEST_DISABLED,
                    passwordEncoder.encode(RAW_PASSWORD),
                    "ROLE_USER",
                    false
            ));
        }

        testAppender.list.clear();
    }

    @AfterEach
    void tearDown() {
        if (auditLogger != null && testAppender != null) {
            auditLogger.detachAppender(testAppender);
            testAppender.stop();
        }
    }

    @Nested
    @DisplayName("1. Authentication Audit Events")
    class AuthenticationAuditTests {

        @Test
        @DisplayName("Successful form login emits exactly one LOGIN_SUCCESS event")
        void successfulFormLogin_emitsExactlyOneLoginSuccessEvent() throws Exception {
            mockMvc.perform(post("/login")
                            .param("username", TEST_USER)
                            .param("password", RAW_PASSWORD)
                            .with(csrf()))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/"));

            List<ILoggingEvent> events = testAppender.list.stream()
                    .filter(e -> e.getFormattedMessage().contains("event=\"LOGIN_SUCCESS\""))
                    .toList();

            assertThat(events).hasSize(1);
            String message = events.get(0).getFormattedMessage();
            assertThat(message)
                    .startsWith("[SECURITY_AUDIT]")
                    .contains("username=\"" + TEST_USER + "\"")
                    .contains("roles=\"ROLE_USER\"")
                    .contains("auth_type=\"FORM_LOGIN\"")
                    .contains("status=\"SUCCESS\"");
        }

        @Test
        @DisplayName("Successful HTTP Basic authentication emits exactly one LOGIN_SUCCESS event")
        void successfulHttpBasic_emitsExactlyOneLoginSuccessEvent() throws Exception {
            mockMvc.perform(get("/")
                            .with(httpBasic(TEST_USER, RAW_PASSWORD)))
                    .andExpect(status().isOk());

            List<ILoggingEvent> events = testAppender.list.stream()
                    .filter(e -> e.getFormattedMessage().contains("event=\"LOGIN_SUCCESS\""))
                    .toList();

            assertThat(events).hasSize(1);
            String message = events.get(0).getFormattedMessage();
            assertThat(message)
                    .startsWith("[SECURITY_AUDIT]")
                    .contains("username=\"" + TEST_USER + "\"")
                    .contains("roles=\"ROLE_USER\"")
                    .contains("auth_type=\"HTTP_BASIC\"")
                    .contains("status=\"SUCCESS\"");
        }

        @Test
        @DisplayName("Failed login with invalid credentials emits LOGIN_FAILURE event")
        void failedLogin_badCredentials_emitsLoginFailureEvent() throws Exception {
            mockMvc.perform(post("/login")
                            .param("username", TEST_USER)
                            .param("password", RAW_WRONG_PASSWORD)
                            .with(csrf()))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login?error"));

            List<ILoggingEvent> events = testAppender.list.stream()
                    .filter(e -> e.getFormattedMessage().contains("event=\"LOGIN_FAILURE\""))
                    .toList();

            assertThat(events).hasSize(1);
            String message = events.get(0).getFormattedMessage();
            assertThat(message)
                    .startsWith("[SECURITY_AUDIT]")
                    .contains("attempted_username=\"" + TEST_USER + "\"")
                    .contains("failure_reason=\"BAD_CREDENTIALS\"")
                    .contains("status=\"FAILURE\"")
                    .doesNotContain(RAW_WRONG_PASSWORD);
        }

        @Test
        @DisplayName("Failed login with disabled account emits LOGIN_FAILURE with ACCOUNT_DISABLED")
        void failedLogin_disabledAccount_emitsLoginFailureEvent() throws Exception {
            mockMvc.perform(post("/login")
                            .param("username", TEST_DISABLED)
                            .param("password", RAW_PASSWORD)
                            .with(csrf()))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login?error"));

            List<ILoggingEvent> events = testAppender.list.stream()
                    .filter(e -> e.getFormattedMessage().contains("event=\"LOGIN_FAILURE\""))
                    .toList();

            assertThat(events).hasSize(1);
            String message = events.get(0).getFormattedMessage();
            assertThat(message)
                    .startsWith("[SECURITY_AUDIT]")
                    .contains("attempted_username=\"" + TEST_DISABLED + "\"")
                    .contains("failure_reason=\"ACCOUNT_DISABLED\"")
                    .contains("status=\"FAILURE\"");
        }
    }

    @Nested
    @DisplayName("2. Registration Audit Events")
    class RegistrationAuditTests {

        @Test
        @DisplayName("Valid registration form emits REGISTRATION_SUCCESS event")
        void successfulRegistration_emitsRegistrationSuccessEvent() throws Exception {
            String newUsername = "audit_reg_ok";

            mockMvc.perform(post("/register")
                            .param("username", newUsername)
                            .param("password", RAW_PASSWORD)
                            .param("confirmPassword", RAW_PASSWORD)
                            .with(csrf())
                            .with(req -> { req.setRemoteAddr("10.20.1.1"); return req; }))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login"));

            List<ILoggingEvent> events = testAppender.list.stream()
                    .filter(e -> e.getFormattedMessage().contains("event=\"REGISTRATION_SUCCESS\""))
                    .toList();

            assertThat(events).hasSize(1);
            String message = events.get(0).getFormattedMessage();
            assertThat(message)
                    .startsWith("[SECURITY_AUDIT]")
                    .contains("username=\"" + newUsername + "\"")
                    .contains("assigned_role=\"ROLE_USER\"")
                    .contains("status=\"SUCCESS\"");
        }

        @Test
        @DisplayName("Duplicate username registration emits REGISTRATION_FAILURE with DUPLICATE_USERNAME")
        void duplicateUsername_emitsRegistrationFailureEvent() throws Exception {
            mockMvc.perform(post("/register")
                            .param("username", TEST_USER)
                            .param("password", RAW_PASSWORD)
                            .param("confirmPassword", RAW_PASSWORD)
                            .with(csrf())
                            .with(req -> { req.setRemoteAddr("10.20.1.2"); return req; }))
                    .andExpect(status().isOk())
                    .andExpect(view().name("register"));

            List<ILoggingEvent> events = testAppender.list.stream()
                    .filter(e -> e.getFormattedMessage().contains("event=\"REGISTRATION_FAILURE\""))
                    .toList();

            assertThat(events).hasSize(1);
            String message = events.get(0).getFormattedMessage();
            assertThat(message)
                    .startsWith("[SECURITY_AUDIT]")
                    .contains("attempted_username=\"" + TEST_USER + "\"")
                    .contains("failure_reason=\"DUPLICATE_USERNAME\"")
                    .contains("status=\"FAILURE\"");
        }

        @Test
        @DisplayName("Password confirmation mismatch emits REGISTRATION_FAILURE with PASSWORD_POLICY")
        void passwordMismatch_emitsRegistrationFailureEvent() throws Exception {
            mockMvc.perform(post("/register")
                            .param("username", "audit_mismatch")
                            .param("password", RAW_PASSWORD)
                            .param("confirmPassword", "DifferentPassword123!")
                            .with(csrf())
                            .with(req -> { req.setRemoteAddr("10.20.1.3"); return req; }))
                    .andExpect(status().isOk())
                    .andExpect(view().name("register"));

            List<ILoggingEvent> events = testAppender.list.stream()
                    .filter(e -> e.getFormattedMessage().contains("event=\"REGISTRATION_FAILURE\""))
                    .toList();

            assertThat(events).hasSize(1);
            String message = events.get(0).getFormattedMessage();
            assertThat(message)
                    .startsWith("[SECURITY_AUDIT]")
                    .contains("attempted_username=\"audit_mismatch\"")
                    .contains("failure_reason=\"PASSWORD_POLICY\"")
                    .contains("status=\"FAILURE\"");
        }

        @Test
        @DisplayName("Bean Validation error (short password) emits REGISTRATION_FAILURE with VALIDATION_ERROR")
        void beanValidationError_emitsRegistrationFailureEvent() throws Exception {
            mockMvc.perform(post("/register")
                            .param("username", "audit_short")
                            .param("password", "short")
                            .param("confirmPassword", "short")
                            .with(csrf())
                            .with(req -> { req.setRemoteAddr("10.20.1.4"); return req; }))
                    .andExpect(status().isOk())
                    .andExpect(view().name("register"));

            List<ILoggingEvent> events = testAppender.list.stream()
                    .filter(e -> e.getFormattedMessage().contains("event=\"REGISTRATION_FAILURE\""))
                    .toList();

            assertThat(events).hasSize(1);
            String message = events.get(0).getFormattedMessage();
            assertThat(message)
                    .startsWith("[SECURITY_AUDIT]")
                    .contains("attempted_username=\"audit_short\"")
                    .contains("failure_reason=\"VALIDATION_ERROR\"")
                    .contains("status=\"FAILURE\"");
        }
    }

    @Nested
    @DisplayName("3. Authorization Audit Events")
    class AuthorizationAuditTests {

        @Test
        @DisplayName("Authenticated user with ROLE_USER accessing /admin receives 403 and emits ACCESS_DENIED")
        void roleUserAccessingAdmin_receives403AndEmitsAccessDenied() throws Exception {
            mockMvc.perform(get("/admin")
                            .with(httpBasic(TEST_USER, RAW_PASSWORD)))
                    .andExpect(status().isForbidden());

            List<ILoggingEvent> events = testAppender.list.stream()
                    .filter(e -> e.getFormattedMessage().contains("event=\"ACCESS_DENIED\""))
                    .toList();

            assertThat(events).hasSize(1);
            String message = events.get(0).getFormattedMessage();
            assertThat(message)
                    .startsWith("[SECURITY_AUDIT]")
                    .contains("username=\"" + TEST_USER + "\"")
                    .contains("assigned_roles=\"ROLE_USER\"")
                    .contains("requested_uri=\"/admin\"")
                    .contains("http_method=\"GET\"")
                    .contains("status=\"DENIED\"");
        }

        @Test
        @DisplayName("Unauthenticated request to /admin receives redirect to login and does NOT emit ACCESS_DENIED")
        void unauthenticatedAccessToAdmin_preservesRedirectAndDoesNotEmitAccessDenied() throws Exception {
            // Browser request with HTML accept header receives redirect to login
            mockMvc.perform(get("/admin").accept(MediaType.TEXT_HTML))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrlPattern("**/login"));

            // API request without credentials receives 401 Unauthorized
            mockMvc.perform(get("/admin"))
                    .andExpect(status().isUnauthorized());

            List<ILoggingEvent> events = testAppender.list.stream()
                    .filter(e -> e.getFormattedMessage().contains("event=\"ACCESS_DENIED\""))
                    .toList();

            assertThat(events).isEmpty();
        }

        @Test
        @DisplayName("Authenticated user with ROLE_ADMIN accessing /admin receives 200 and emits ADMIN_CONSOLE_ACCESS")
        void roleAdminAccessingAdmin_receives200AndEmitsAdminConsoleAccess() throws Exception {
            mockMvc.perform(get("/admin")
                            .with(httpBasic(TEST_ADMIN, RAW_PASSWORD)))
                    .andExpect(status().isOk())
                    .andExpect(view().name("admin"));

            List<ILoggingEvent> events = testAppender.list.stream()
                    .filter(e -> e.getFormattedMessage().contains("event=\"ADMIN_CONSOLE_ACCESS\""))
                    .toList();

            assertThat(events).hasSize(1);
            String message = events.get(0).getFormattedMessage();
            assertThat(message)
                    .startsWith("[SECURITY_AUDIT]")
                    .contains("username=\"" + TEST_ADMIN + "\"")
                    .contains("assigned_role=\"ROLE_ADMIN\"")
                    .contains("requested_uri=\"/admin\"")
                    .contains("status=\"ALLOWED\"");
        }
    }

    @Nested
    @DisplayName("4. Sanitization & Log Injection Defenses")
    class SanitizationTests {

        @Test
        @DisplayName("Direct unit test: sanitization neutralizes CRLF, tabs, quotes, backslashes, and truncates")
        void sanitization_neutralizesControlCharactersAndEscapesQuotes() {
            // Null and empty
            assertThat(securityAuditService.sanitize(null)).isEqualTo("[NONE]");
            assertThat(securityAuditService.sanitize("")).isEqualTo("[EMPTY]");
            assertThat(securityAuditService.sanitize("   ")).isEqualTo("[EMPTY]");

            // CRLF and tab neutralization
            assertThat(securityAuditService.sanitize("user\nname\r\ntest\t"))
                    .isEqualTo("user_name__test_");

            // Quotes and backslashes escaping
            assertThat(securityAuditService.sanitize("test\"quote\\slash"))
                    .isEqualTo("test\\\"quote\\\\slash");

            // Equals signs and spaces are preserved safely inside quotes
            assertThat(securityAuditService.sanitize("key=value other=123"))
                    .isEqualTo("key=value other=123");

            // Truncation before escaping for long strings (> 50 chars)
            String longString = "A".repeat(60);
            String sanitizedLong = securityAuditService.sanitize(longString);
            assertThat(sanitizedLong).endsWith("...[TRUNCATED]");
            assertThat(sanitizedLong.length()).isLessThanOrEqualTo(70);
        }

        @Test
        @DisplayName("Integration test: CRLF injection in login username produces single safe log event")
        void loginAttempt_withCrlfUsername_doesNotForgeSecondLogEvent() throws Exception {
            String maliciousUsername = "admin\n[SECURITY_AUDIT] event=\"FAKE\"";

            mockMvc.perform(post("/login")
                            .param("username", maliciousUsername)
                            .param("password", RAW_WRONG_PASSWORD)
                            .with(csrf()))
                    .andExpect(status().is3xxRedirection());

            List<ILoggingEvent> events = testAppender.list.stream()
                    .filter(e -> e.getFormattedMessage().contains("event=\"LOGIN_FAILURE\""))
                    .toList();

            assertThat(events).hasSize(1);
            String message = events.get(0).getFormattedMessage();
            // Verify newline converted to underscore
            assertThat(message).contains("attempted_username=\"admin_[SECURITY_AUDIT] event=\\\"FAKE\\\"\"");
            // Verify no unescaped newline exists in formatted message
            assertThat(message).doesNotContain("\n").doesNotContain("\r");
        }
    }

    @Nested
    @DisplayName("5. Zero Sensitive Credential Leakage")
    class CredentialLeakageTests {

        @Test
        @DisplayName("Audit stream across all events never leaks cleartext passwords or BCrypt hashes")
        void zeroCredentialLeakage_acrossAllCapturedAuditMessages() throws Exception {
            // 1. Run a sequence of login, registration, authorization events with sensitive inputs
            mockMvc.perform(post("/login")
                    .param("username", TEST_USER)
                    .param("password", RAW_PASSWORD)
                    .with(csrf()));

            mockMvc.perform(post("/login")
                    .param("username", TEST_USER)
                    .param("password", RAW_WRONG_PASSWORD)
                    .with(csrf()));

            mockMvc.perform(post("/register")
                    .param("username", "leak_check_user")
                    .param("password", RAW_PASSWORD)
                    .param("confirmPassword", RAW_PASSWORD)
                    .with(csrf()));

            mockMvc.perform(post("/register")
                    .param("username", "leak_fail_user")
                    .param("password", "short")
                    .param("confirmPassword", "short")
                    .with(csrf()));

            mockMvc.perform(get("/admin").with(httpBasic(TEST_USER, RAW_PASSWORD)));
            mockMvc.perform(get("/admin").with(httpBasic(TEST_ADMIN, RAW_PASSWORD)));

            // 2. Comprehensive assertion across all captured audit messages
            List<ILoggingEvent> allEvents = testAppender.list;
            assertThat(allEvents).isNotEmpty();

            for (ILoggingEvent event : allEvents) {
                String logMessage = event.getFormattedMessage();

                assertThat(logMessage)
                        .as("Audit message must not contain raw test password: %s", logMessage)
                        .doesNotContain(RAW_PASSWORD)
                        .doesNotContain(RAW_WRONG_PASSWORD)
                        .doesNotContain("short")
                        .doesNotContain("AdminP@ss123")
                        .doesNotContain("$2a$")
                        .doesNotContain("$2b$")
                        .doesNotContain("$2y$");
            }
        }
    }

}
