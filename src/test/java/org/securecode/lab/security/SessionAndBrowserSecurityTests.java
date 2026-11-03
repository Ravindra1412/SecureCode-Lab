/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.security;

import jakarta.servlet.http.HttpSession;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.securecode.lab.entity.UserEntity;
import org.securecode.lab.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.web.ServerProperties;
import org.springframework.boot.env.PropertiesPropertySourceLoader;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.web.server.Cookie.SameSite;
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

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Stage 9 Integration Tests: Session & CSRF Security Hardening.
 *
 * Verifies CSRF rejection, session fixation protection (changeSessionId),
 * logout session destruction and subsequent access restrictions,
 * HTTP security response headers, HSTS protocol boundaries, and
 * session cookie configuration resolution across environments.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class SessionAndBrowserSecurityTests {

    private static final String TEST_USERNAME = "session_user";
    private static final String TEST_PASSWORD = "SessionPass123!";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private ServerProperties serverProperties;

    @BeforeEach
    void setUp() {
        if (userRepository.findByUsername(TEST_USERNAME).isEmpty()) {
            userRepository.save(new UserEntity(
                    TEST_USERNAME,
                    passwordEncoder.encode(TEST_PASSWORD),
                    "ROLE_USER",
                    true
            ));
        }
    }

    @Nested
    @DisplayName("Group A — CSRF Protection")
    class CsrfProtectionTests {

        @Test
        @DisplayName("1. POST /login without CSRF token is rejected with 403 Forbidden")
        void loginWithoutCsrf_rejectedWith403() throws Exception {
            mockMvc.perform(post("/login")
                            .param("username", TEST_USERNAME)
                            .param("password", TEST_PASSWORD))
                    .andExpect(status().isForbidden());
        }

        @Test
        @DisplayName("2. POST /logout without CSRF token is rejected with 403 Forbidden")
        void logoutWithoutCsrf_rejectedWith403() throws Exception {
            mockMvc.perform(post("/logout"))
                    .andExpect(status().isForbidden());
        }

        @Test
        @DisplayName("3. POST /register with invalid CSRF token is rejected with 403 Forbidden")
        void registerWithInvalidCsrf_rejectedWith403() throws Exception {
            mockMvc.perform(post("/register")
                            .param("username", "csrf_intruder")
                            .param("password", "ValidPass123!")
                            .param("confirmPassword", "ValidPass123!")
                            .with(csrf().useInvalidToken()))
                    .andExpect(status().isForbidden());
        }
    }

    @Nested
    @DisplayName("Group B — Session Fixation Protection")
    class SessionFixationTests {

        @Test
        @DisplayName("4. Form login rotates session ID via changeSessionId() and preserves pre-login session attributes")
        void formLogin_rotatesSessionId_andPreservesSessionAttributes() throws Exception {
            MockHttpSession preLoginSession = new MockHttpSession();
            String originalSessionId = preLoginSession.getId();
            preLoginSession.setAttribute("PRE_LOGIN_ATTR", "PRESERVED_VALUE");

            MvcResult result = mockMvc.perform(post("/login")
                            .session(preLoginSession)
                            .param("username", TEST_USERNAME)
                            .param("password", TEST_PASSWORD)
                            .with(csrf()))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/"))
                    .andReturn();

            HttpSession postLoginSession = result.getRequest().getSession(false);
            assertThat(postLoginSession).isNotNull();

            // Verify session ID changed (preventing session fixation)
            assertThat(postLoginSession.getId()).isNotEqualTo(originalSessionId);

            // Verify pre-existing session attributes are preserved across ID rotation
            assertThat(postLoginSession.getAttribute("PRE_LOGIN_ATTR")).isEqualTo("PRESERVED_VALUE");
        }
    }

    @Nested
    @DisplayName("Group C — Logout and Unauthenticated Access")
    class LogoutAndAccessTests {

        @Test
        @DisplayName("5. POST /logout with CSRF invalidates session and redirects to /login?logout")
        void logoutWithCsrf_invalidatesSession_andRedirectsToLogin() throws Exception {
            MockHttpSession userSession = new MockHttpSession();

            // Authenticate user to establish an active session
            mockMvc.perform(post("/login")
                            .session(userSession)
                            .param("username", TEST_USERNAME)
                            .param("password", TEST_PASSWORD)
                            .with(csrf()))
                    .andExpect(status().is3xxRedirection());

            // Perform logout with valid CSRF token as browser HTML form submission
            mockMvc.perform(post("/logout")
                            .session(userSession)
                            .accept(MediaType.TEXT_HTML)
                            .with(csrf()))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login?logout"));

            // Verify session invalidation
            assertThat(userSession.isInvalid()).isTrue();
        }

        @Test
        @DisplayName("6. Fresh unauthenticated browser request to protected / receives 302 redirecting to login")
        void unauthenticatedBrowserAccessToProtectedResource_redirectsToLogin() throws Exception {
            mockMvc.perform(get("/").accept(MediaType.TEXT_HTML))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrlPattern("**/login"));
        }

        @Test
        @DisplayName("7. Fresh unauthenticated API request to protected / receives 401 Unauthorized with Basic challenge")
        void unauthenticatedApiAccessToProtectedResource_returns401() throws Exception {
            mockMvc.perform(get("/").accept(MediaType.APPLICATION_JSON))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string("WWW-Authenticate", containsString("Basic")));
        }
    }

    @Nested
    @DisplayName("Group D — Security Response Headers")
    class SecurityHeadersTests {

        @Test
        @DisplayName("8. Public endpoint includes X-Frame-Options: DENY")
        void responseIncludes_xFrameOptionsDeny() throws Exception {
            mockMvc.perform(get("/register"))
                    .andExpect(status().isOk())
                    .andExpect(header().string("X-Frame-Options", "DENY"));
        }

        @Test
        @DisplayName("9. Public endpoint includes X-Content-Type-Options: nosniff")
        void responseIncludes_xContentTypeOptionsNosniff() throws Exception {
            mockMvc.perform(get("/register"))
                    .andExpect(status().isOk())
                    .andExpect(header().string("X-Content-Type-Options", "nosniff"));
        }

        @Test
        @DisplayName("10. Authenticated response includes Cache-Control: no-cache, no-store headers")
        void authenticatedResponseIncludes_cacheControlHeaders() throws Exception {
            mockMvc.perform(get("/").with(httpBasic(TEST_USERNAME, TEST_PASSWORD)))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Cache-Control", containsString("no-cache")))
                    .andExpect(header().string("Cache-Control", containsString("no-store")))
                    .andExpect(header().string("Cache-Control", containsString("max-age=0")))
                    .andExpect(header().string("Cache-Control", containsString("must-revalidate")))
                    .andExpect(header().string("Pragma", "no-cache"))
                    .andExpect(header().string("Expires", "0"));
        }

        @Test
        @DisplayName("10a. Stage 12: Public endpoint includes Content-Security-Policy header with expected directives")
        void responseIncludes_contentSecurityPolicyHeader() throws Exception {
            String expectedCsp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";
            mockMvc.perform(get("/register"))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Content-Security-Policy", expectedCsp));
        }

        @Test
        @DisplayName("10b. Stage 12: Public endpoint includes Referrer-Policy: strict-origin-when-cross-origin")
        void responseIncludes_referrerPolicyHeader() throws Exception {
            mockMvc.perform(get("/register"))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Referrer-Policy", "strict-origin-when-cross-origin"));
        }
    }

    @Nested
    @DisplayName("Group E — HSTS Behavior")
    class HstsTests {

        @Test
        @DisplayName("11. Plain HTTP request suppresses HSTS header per RFC 6797")
        void httpRequest_doesNotIncludeHstsHeader() throws Exception {
            mockMvc.perform(get("/register"))
                    .andExpect(status().isOk())
                    .andExpect(header().doesNotExist("Strict-Transport-Security"));
        }

        @Test
        @DisplayName("12. Secure HTTPS request includes Strict-Transport-Security with max-age=31536000 and includeSubDomains")
        void httpsRequest_includesHstsHeader() throws Exception {
            mockMvc.perform(get("/register").secure(true))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Strict-Transport-Security", containsString("max-age=31536000")))
                    .andExpect(header().string("Strict-Transport-Security", containsString("includeSubDomains")));
        }
    }

    @Nested
    @DisplayName("Group F — Session Cookie Configuration")
    class SessionCookieConfigurationTests {

        @Test
        @DisplayName("13. Resolved session cookie configuration has HttpOnly explicitly set to true")
        void sessionCookieConfig_httpOnlyIsTrue() {
            assertThat(serverProperties.getServlet().getSession().getCookie().getHttpOnly())
                    .as("server.servlet.session.cookie.http-only must resolve to true")
                    .isTrue();
        }

        @Test
        @DisplayName("14. Resolved session cookie configuration has SameSite explicitly set to LAX")
        void sessionCookieConfig_sameSiteIsLax() {
            assertThat(serverProperties.getServlet().getSession().getCookie().getSameSite())
                    .as("server.servlet.session.cookie.same-site must resolve to SameSite.LAX")
                    .isEqualTo(SameSite.LAX);
        }

        @Test
        @DisplayName("15. Development configuration explicitly resolves Secure to false; test profile defaults to false")
        void sessionCookieConfig_secureIsFalseByDefaultInDevAndTest() throws Exception {
            // 1. Verify development profile property source explicitly resolves Secure to false
            PropertiesPropertySourceLoader loader = new PropertiesPropertySourceLoader();
            List<PropertySource<?>> devSources = loader.load("dev", new ClassPathResource("application-dev.properties"));
            assertThat(devSources).isNotEmpty();

            MockEnvironment devEnv = new MockEnvironment();
            devSources.forEach(devEnv.getPropertySources()::addLast);

            String rawDevSecure = devEnv.getProperty("server.servlet.session.cookie.secure");
            assertThat(rawDevSecure)
                    .as("Development configuration must explicitly define server.servlet.session.cookie.secure")
                    .isNotNull();
            assertThat(rawDevSecure).isEqualTo("false");
            assertThat(devEnv.getProperty("server.servlet.session.cookie.secure", Boolean.class)).isFalse();

            // 2. Distinguish active test environment ServerProperties (unspecified in application-test.properties, defaults to false)
            Boolean testSecure = serverProperties.getServlet().getSession().getCookie().getSecure();
            assertThat(testSecure).isNotEqualTo(Boolean.TRUE);
        }

        @Test
        @DisplayName("16. Production profile genuinely resolves session cookie Secure to true from application-prod.properties")
        void sessionCookieConfig_productionProfileEnforcesSecureTrue() throws Exception {
            PropertiesPropertySourceLoader loader = new PropertiesPropertySourceLoader();
            List<PropertySource<?>> prodSources = loader.load("prod", new ClassPathResource("application-prod.properties"));
            assertThat(prodSources).isNotEmpty();

            MockEnvironment prodEnv = new MockEnvironment();
            prodSources.forEach(prodEnv.getPropertySources()::addLast);

            String rawProdSecure = prodEnv.getProperty("server.servlet.session.cookie.secure");
            assertThat(rawProdSecure)
                    .as("Production configuration must explicitly define server.servlet.session.cookie.secure")
                    .isNotNull();
            assertThat(rawProdSecure).isEqualTo("true");
            assertThat(prodEnv.getProperty("server.servlet.session.cookie.secure", Boolean.class)).isTrue();
        }
    }
}
