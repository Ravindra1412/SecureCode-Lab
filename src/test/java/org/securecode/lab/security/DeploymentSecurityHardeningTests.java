/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.security;

import jakarta.servlet.RequestDispatcher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.securecode.lab.dto.RegistrationForm;
import org.securecode.lab.entity.UserEntity;
import org.securecode.lab.exception.DuplicateUsernameException;
import org.securecode.lab.repository.UserRepository;
import org.securecode.lab.service.RegistrationService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.web.ServerProperties;
import org.springframework.boot.env.PropertiesPropertySourceLoader;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.MediaType;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

/**
 * Stage 2 Integration Tests: Deployment Security Hardening.
 *
 * Verifies production error response information disclosure suppression,
 * authentication failure equivalence (preventing username enumeration),
 * reverse-proxy trust configuration and spoofing defenses, explicit logout
 * cookie deletion, and case-sensitive username consistency.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class DeploymentSecurityHardeningTests {

    private static final String VALID_USER = "deploy_user";
    private static final String VALID_PASSWORD = "DeployPass123!";
    private static final AtomicInteger IP_COUNTER = new AtomicInteger(400);

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private RegistrationService registrationService;

    @Autowired
    private ServerProperties serverProperties;

    private String nextClientIp() {
        return "198.51.100." + (IP_COUNTER.incrementAndGet() % 250 + 1);
    }

    @BeforeEach
    void setUp() {
        if (userRepository.findByUsername(VALID_USER).isEmpty()) {
            userRepository.save(new UserEntity(
                    VALID_USER,
                    passwordEncoder.encode(VALID_PASSWORD),
                    "ROLE_USER",
                    true
            ));
        }
    }

    @Nested
    @DisplayName("Group A — Error Handling & Information Disclosure Suppression")
    class ErrorHandlingTests {

        @Test
        @DisplayName("1. Branded error page renders without leaking internal stack traces or exception details")
        void errorPage_rendersCleanlyWithoutStackTrace() throws Exception {
            mockMvc.perform(get("/error")
                            .requestAttr(RequestDispatcher.ERROR_STATUS_CODE, 500)
                            .requestAttr(RequestDispatcher.ERROR_MESSAGE, "Internal database error")
                            .requestAttr(RequestDispatcher.ERROR_EXCEPTION, new RuntimeException("Sensitive database syntax error"))
                            .accept(MediaType.TEXT_HTML))
                    .andExpect(status().isInternalServerError())
                    .andExpect(view().name("error"))
                    .andExpect(content().string(containsString("SecureCode Lab")))
                    .andExpect(content().string(containsString("An Error Occurred")))
                    .andExpect(content().string(not(containsString("RuntimeException"))))
                    .andExpect(content().string(not(containsString("Sensitive database syntax error"))))
                    .andExpect(content().string(not(containsString("at org.springframework"))));
        }

        @Test
        @DisplayName("2. Resolved application properties enforce strict error suppression in baseline")
        void errorProperties_suppressStackTracesInBaseline() {
            assertThat(serverProperties.getError().getIncludeStacktrace())
                    .as("Stack traces must never be included in error responses")
                    .isEqualTo(org.springframework.boot.autoconfigure.web.ErrorProperties.IncludeAttribute.NEVER);
            assertThat(serverProperties.getError().getIncludeMessage())
                    .as("Internal error messages must never be included")
                    .isEqualTo(org.springframework.boot.autoconfigure.web.ErrorProperties.IncludeAttribute.NEVER);
            assertThat(serverProperties.getError().getIncludeBindingErrors())
                    .as("Binding validation errors must never be included in default error dispatch")
                    .isEqualTo(org.springframework.boot.autoconfigure.web.ErrorProperties.IncludeAttribute.NEVER);
            assertThat(serverProperties.getError().isIncludeException())
                    .as("Exception class names must not be included")
                    .isFalse();
        }

        @Test
        @DisplayName("3. Production profile configuration explicitly declares zero-disclosure error properties")
        void errorProperties_productionConfigExplicitlySuppressesDisclosure() throws Exception {
            PropertiesPropertySourceLoader loader = new PropertiesPropertySourceLoader();
            List<PropertySource<?>> prodSources = loader.load("prod", new ClassPathResource("application-prod.properties"));
            assertThat(prodSources).isNotEmpty();

            MockEnvironment prodEnv = new MockEnvironment();
            prodSources.forEach(prodEnv.getPropertySources()::addLast);

            assertThat(prodEnv.getProperty("server.error.include-stacktrace")).isEqualTo("never");
            assertThat(prodEnv.getProperty("server.error.include-message")).isEqualTo("never");
            assertThat(prodEnv.getProperty("server.error.include-binding-errors")).isEqualTo("never");
            assertThat(prodEnv.getProperty("server.error.include-exception")).isEqualTo("false");
        }

        @Test
        @DisplayName("4. Development profile configuration safely allows error messages for local debugging")
        void errorProperties_developmentConfigEnablesDebugging() throws Exception {
            PropertiesPropertySourceLoader loader = new PropertiesPropertySourceLoader();
            List<PropertySource<?>> devSources = loader.load("dev", new ClassPathResource("application-dev.properties"));
            assertThat(devSources).isNotEmpty();

            MockEnvironment devEnv = new MockEnvironment();
            devSources.forEach(devEnv.getPropertySources()::addLast);

            assertThat(devEnv.getProperty("server.error.include-message")).isEqualTo("always");
            assertThat(devEnv.getProperty("server.error.include-binding-errors")).isEqualTo("always");
            assertThat(devEnv.getProperty("server.error.include-stacktrace")).isEqualTo("on-param");
        }
    }

    @Nested
    @DisplayName("Group B — Authentication Failure Equivalence (Username Enumeration Defense)")
    class UsernameEnumerationDefenseTests {

        @Test
        @DisplayName("5. Form login returns identical redirect to /login?error for non-existent and wrong-password attempts")
        void formLogin_authenticationFailuresAreIndistinguishable() throws Exception {
            String ip1 = nextClientIp();
            String ip2 = nextClientIp();

            // Attempt with non-existent username
            MvcResult nonExistentResult = mockMvc.perform(post("/login")
                            .param("username", "non_existent_user_999")
                            .param("password", "AnyPassword123!")
                            .with(csrf())
                            .with(req -> { req.setRemoteAddr(ip1); return req; }))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login?error"))
                    .andReturn();

            // Attempt with valid username but wrong password
            MvcResult wrongPasswordResult = mockMvc.perform(post("/login")
                            .param("username", VALID_USER)
                            .param("password", "WrongPassword123!")
                            .with(csrf())
                            .with(req -> { req.setRemoteAddr(ip2); return req; }))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login?error"))
                    .andReturn();

            assertThat(nonExistentResult.getResponse().getRedirectedUrl())
                    .isEqualTo(wrongPasswordResult.getResponse().getRedirectedUrl());
        }

        @Test
        @DisplayName("6. HTTP Basic returns identical 401 challenge for non-existent and wrong-password attempts")
        void httpBasic_authenticationFailuresAreIndistinguishable() throws Exception {
            String ip1 = nextClientIp();
            String ip2 = nextClientIp();

            MvcResult nonExistentResult = mockMvc.perform(get("/")
                            .with(httpBasic("non_existent_basic_user", "AnyPassword123!"))
                            .with(req -> { req.setRemoteAddr(ip1); return req; }))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string("WWW-Authenticate", containsString("Basic")))
                    .andReturn();

            MvcResult wrongPasswordResult = mockMvc.perform(get("/")
                            .with(httpBasic(VALID_USER, "WrongPassword123!"))
                            .with(req -> { req.setRemoteAddr(ip2); return req; }))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string("WWW-Authenticate", containsString("Basic")))
                    .andReturn();

            assertThat(nonExistentResult.getResponse().getStatus())
                    .isEqualTo(wrongPasswordResult.getResponse().getStatus());
            assertThat(nonExistentResult.getResponse().getHeader("WWW-Authenticate"))
                    .isEqualTo(wrongPasswordResult.getResponse().getHeader("WWW-Authenticate"));
        }
    }

    @Nested
    @DisplayName("Group C — Reverse Proxy Trust Boundary & Forwarded Header Hardening")
    class ReverseProxyHardeningTests {

        @Test
        @DisplayName("7. Production profile configures Tomcat native valve with narrow loopback default and environment override")
        void productionProfile_configuresTomcatNativeRemoteIpValve() throws Exception {
            PropertiesPropertySourceLoader loader = new PropertiesPropertySourceLoader();
            List<PropertySource<?>> prodSources = loader.load("prod", new ClassPathResource("application-prod.properties"));
            assertThat(prodSources).isNotEmpty();

            MockEnvironment prodEnv = new MockEnvironment();
            prodSources.forEach(prodEnv.getPropertySources()::addLast);

            assertThat(prodEnv.getProperty("server.forward-headers-strategy")).isEqualTo("native");
            assertThat(prodEnv.getProperty("server.tomcat.remoteip.remote-ip-header")).isEqualTo("X-Forwarded-For");
            assertThat(prodEnv.getProperty("server.tomcat.remoteip.protocol-header")).isEqualTo("X-Forwarded-Proto");
            assertThat(prodEnv.getProperty("server.tomcat.remoteip.protocol-header-https-value")).isEqualTo("https");

            // Verify default resolves strictly to loopback when FORWARDED_INTERNAL_PROXIES is unset
            String internalProxies = prodEnv.getProperty("server.tomcat.remoteip.internal-proxies");
            assertThat(internalProxies).isEqualTo("127\\.0\\.0\\.1|::1");
        }

        @Test
        @DisplayName("8. Production profile permits deployment environment to supply trusted cloud proxy regular expression")
        void productionProfile_acceptsCustomInternalProxiesFromEnvironment() throws Exception {
            PropertiesPropertySourceLoader loader = new PropertiesPropertySourceLoader();
            List<PropertySource<?>> prodSources = loader.load("prod", new ClassPathResource("application-prod.properties"));
            assertThat(prodSources).isNotEmpty();

            MockEnvironment prodEnv = new MockEnvironment();
            // Simulate cloud deployment supplying custom proxy IP regex (Tomcat RemoteIpValve uses Java regex, not CIDR)
            prodEnv.setProperty("FORWARDED_INTERNAL_PROXIES", "10\\.0\\.0\\.\\d{1,3}");
            prodSources.forEach(prodEnv.getPropertySources()::addLast);

            String internalProxies = prodEnv.getProperty("server.tomcat.remoteip.internal-proxies");
            assertThat(internalProxies).isEqualTo("10\\.0\\.0\\.\\d{1,3}");
        }

        @Test
        @DisplayName("9. Direct client sending spoofed X-Forwarded-For does not alter socket remoteAddr in untrusted baseline")
        void spoofedXForwardedFor_ignoredByDirectConnection() throws Exception {
            String directSocketIp = nextClientIp();
            String spoofedClientIp = "203.0.113.199";

            mockMvc.perform(get("/register")
                            .header("X-Forwarded-For", spoofedClientIp)
                            .with(req -> {
                                req.setRemoteAddr(directSocketIp);
                                return req;
                            }))
                    .andExpect(status().isOk())
                    .andExpect(result -> {
                        // In default configuration (no reverse proxy valve), socket remote address is preserved
                        assertThat(result.getRequest().getRemoteAddr()).isEqualTo(directSocketIp);
                        assertThat(result.getRequest().getRemoteAddr()).isNotEqualTo(spoofedClientIp);
                    });
        }
    }

    @Nested
    @DisplayName("Group D — Post-Logout Cookie Deletion")
    class LogoutCookieDeletionTests {

        @Test
        @DisplayName("10. POST /logout deletes JSESSIONID cookie via Set-Cookie header")
        void logoutWithCsrf_deletesJSessionIdCookie() throws Exception {
            MockHttpSession session = new MockHttpSession();

            mockMvc.perform(post("/logout")
                            .session(session)
                            .with(csrf())
                            .accept(MediaType.TEXT_HTML))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login?logout"))
                    .andExpect(header().string("Set-Cookie", containsString("JSESSIONID=")))
                    .andExpect(header().string("Set-Cookie", containsString("Max-Age=0")));

            assertThat(session.isInvalid()).isTrue();
        }
    }

    @Nested
    @DisplayName("Group E — Username Consistency & Database Uniqueness")
    class UsernameConsistencyTests {

        @Test
        @DisplayName("11. Verifies case-sensitive uniqueness and duplicate rejection on exact match")
        void username_exactDuplicateRejected_andCaseSensitivityPreserved() {
            String baseUsername = "DeployUserCase";

            // 1. Initial registration succeeds
            RegistrationForm form1 = new RegistrationForm(baseUsername, "ValidPassword123!", "ValidPassword123!");
            UserEntity user1 = registrationService.registerUser(form1);
            assertThat(user1.getId()).isNotNull();

            // 2. Exact match duplicate registration throws DuplicateUsernameException
            RegistrationForm duplicateForm = new RegistrationForm(baseUsername, "ValidPassword123!", "ValidPassword123!");
            assertThatThrownBy(() -> registrationService.registerUser(duplicateForm))
                    .isInstanceOf(DuplicateUsernameException.class)
                    .hasMessage("Username is already taken.");

            // 3. Document case-sensitivity: lookup by exact casing matches, different casing does not
            assertThat(userRepository.findByUsername(baseUsername)).isPresent();
            assertThat(userRepository.findByUsername(baseUsername.toLowerCase())).isEmpty();
        }
    }
}
