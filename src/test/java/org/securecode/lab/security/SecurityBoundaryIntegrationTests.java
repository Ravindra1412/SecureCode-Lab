/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.securecode.lab.entity.UserEntity;
import org.securecode.lab.ratelimit.RateLimiterService;
import org.securecode.lab.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

/**
 * Stage 11 Security Boundary Integration Tests.
 *
 * Validates authorization boundaries on administrative resources, HTTP method tampering immunity,
 * post-logout session invalidation verification, cross-session and header-based CSRF protections,
 * malformed HTTP Basic authentication robustness, and error response information leakage prevention.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class SecurityBoundaryIntegrationTests {

    private static final String TEST_USER = "boundary_user";
    private static final String TEST_ADMIN = "boundary_admin";
    private static final String TEST_PASSWORD = "BoundaryPass123!";

    private static final AtomicInteger IP_COUNTER = new AtomicInteger(100);

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired(required = false)
    private RateLimiterService rateLimiterService;

    @BeforeEach
    void setUp() {
        if (rateLimiterService != null) {
            rateLimiterService.reset();
        }

        if (userRepository.findByUsername(TEST_USER).isEmpty()) {
            userRepository.save(new UserEntity(
                    TEST_USER,
                    passwordEncoder.encode(TEST_PASSWORD),
                    "ROLE_USER",
                    true
            ));
        }

        if (userRepository.findByUsername(TEST_ADMIN).isEmpty()) {
            userRepository.save(new UserEntity(
                    TEST_ADMIN,
                    passwordEncoder.encode(TEST_PASSWORD),
                    "ROLE_ADMIN",
                    true
            ));
        }
    }

    private String nextClientIp() {
        return "10.88.1." + (IP_COUNTER.incrementAndGet() % 250 + 1);
    }

    // =========================================================================================
    // A. Administrative URL Boundaries
    // =========================================================================================
    @Nested
    @DisplayName("A. Administrative URL Boundaries")
    class AdministrativeUrlBoundariesTests {

        @Test
        @DisplayName("Unauthenticated browser HTML request to /admin receives 302 Found redirecting to login")
        void unauthenticated_browserAccessToAdmin_redirectsToLogin() throws Exception {
            mockMvc.perform(get("/admin").accept(MediaType.TEXT_HTML))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrlPattern("**/login"));
        }

        @Test
        @DisplayName("Unauthenticated API request to /admin receives 401 Unauthorized with Basic challenge")
        void unauthenticated_apiAccessToAdmin_returns401() throws Exception {
            mockMvc.perform(get("/admin").accept(MediaType.APPLICATION_JSON))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string("WWW-Authenticate", containsString("Basic")));
        }

        @Test
        @DisplayName("Authenticated ROLE_USER receives 403 Forbidden accessing /admin")
        void roleUser_accessToAdmin_returns403Forbidden() throws Exception {
            mockMvc.perform(get("/admin").with(httpBasic(TEST_USER, TEST_PASSWORD)))
                    .andExpect(status().isForbidden());
        }

        @Test
        @DisplayName("Authenticated ROLE_ADMIN receives 200 OK and renders admin view on /admin")
        void roleAdmin_accessToAdmin_returns200Ok() throws Exception {
            mockMvc.perform(get("/admin").with(httpBasic(TEST_ADMIN, TEST_PASSWORD)))
                    .andExpect(status().isOk())
                    .andExpect(view().name("admin"));
        }

        @Test
        @DisplayName("Authenticated ROLE_USER receives 403 Forbidden accessing admin subpaths (/admin/**)")
        void roleUser_accessToAdminSubpaths_returns403Forbidden() throws Exception {
            String[] subpaths = {"/admin/users", "/admin/settings", "/admin/system/metrics", "/admin/audit/logs"};
            for (String subpath : subpaths) {
                mockMvc.perform(get(subpath).with(httpBasic(TEST_USER, TEST_PASSWORD)))
                        .andExpect(status().isForbidden());
            }
        }

        @Test
        @DisplayName("Authenticated ROLE_ADMIN passes authorization on unmapped admin subpaths, receiving 404 Not Found")
        void roleAdmin_accessToUnmappedAdminSubpaths_returns404NotFound() throws Exception {
            // Authorized admin passes Spring Security filter chain; unmapped subpath produces 404 from MVC DispatcherServlet
            mockMvc.perform(get("/admin/nonexistent-subpath").with(httpBasic(TEST_ADMIN, TEST_PASSWORD)))
                    .andExpect(status().isNotFound());
        }

        @Test
        @DisplayName("Trailing slash /admin/ as ROLE_USER is blocked with 403 Forbidden")
        void roleUser_trailingSlashOnAdmin_returns403Forbidden() throws Exception {
            mockMvc.perform(get("/admin/").with(httpBasic(TEST_USER, TEST_PASSWORD)))
                    .andExpect(status().isForbidden());
        }

        @Test
        @DisplayName("Trailing slash /admin/ as ROLE_ADMIN passes authorization without 403 Forbidden")
        void roleAdmin_trailingSlashOnAdmin_passesAuthorization() throws Exception {
            MvcResult result = mockMvc.perform(get("/admin/").with(httpBasic(TEST_ADMIN, TEST_PASSWORD)))
                    .andReturn();
            // Administrator is authorized; depending on trailing-slash configuration status is 200 or 404, but NEVER 403
            int status = result.getResponse().getStatus();
            assertThat(status).isNotEqualTo(403);
            assertThat(status).isIn(200, 404);
        }

        @Test
        @DisplayName("Administrative response includes Content-Security-Policy and Referrer-Policy headers")
        void adminResponse_includesCspAndReferrerPolicyHeaders() throws Exception {
            String expectedCsp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";
            mockMvc.perform(get("/admin").with(httpBasic(TEST_ADMIN, TEST_PASSWORD)))
                    .andExpect(status().isOk())
                    .andExpect(header().string("Content-Security-Policy", expectedCsp))
                    .andExpect(header().string("Referrer-Policy", "strict-origin-when-cross-origin"));
        }
    }

    // =========================================================================================
    // B. HTTP Method Tampering
    // =========================================================================================
    @Nested
    @DisplayName("B. HTTP Method Tampering")
    class HttpMethodTamperingTests {

        @Test
        @DisplayName("ROLE_USER dispatching POST, PUT, DELETE, PATCH to /admin receives 403 Forbidden")
        void roleUser_httpMethodTamperingOnAdmin_deniedWith403() throws Exception {
            mockMvc.perform(post("/admin").with(httpBasic(TEST_USER, TEST_PASSWORD)).with(csrf()))
                    .andExpect(status().isForbidden());

            mockMvc.perform(put("/admin").with(httpBasic(TEST_USER, TEST_PASSWORD)).with(csrf()))
                    .andExpect(status().isForbidden());

            mockMvc.perform(delete("/admin").with(httpBasic(TEST_USER, TEST_PASSWORD)).with(csrf()))
                    .andExpect(status().isForbidden());

            mockMvc.perform(patch("/admin").with(httpBasic(TEST_USER, TEST_PASSWORD)).with(csrf()))
                    .andExpect(status().isForbidden());
        }

        @Test
        @DisplayName("ROLE_ADMIN dispatching non-GET methods to /admin passes authorization and receives 405 Method Not Allowed")
        void roleAdmin_nonGetMethodsOnAdmin_returns405MethodNotAllowed() throws Exception {
            // Admin is authorized by Spring Security, but AdminController only implements @GetMapping("/admin")
            mockMvc.perform(post("/admin").with(httpBasic(TEST_ADMIN, TEST_PASSWORD)).with(csrf()))
                    .andExpect(status().isMethodNotAllowed());

            mockMvc.perform(put("/admin").with(httpBasic(TEST_ADMIN, TEST_PASSWORD)).with(csrf()))
                    .andExpect(status().isMethodNotAllowed());

            mockMvc.perform(delete("/admin").with(httpBasic(TEST_ADMIN, TEST_PASSWORD)).with(csrf()))
                    .andExpect(status().isMethodNotAllowed());

            mockMvc.perform(patch("/admin").with(httpBasic(TEST_ADMIN, TEST_PASSWORD)).with(csrf()))
                    .andExpect(status().isMethodNotAllowed());
        }
    }

    // =========================================================================================
    // C. Post-Logout Session Reuse
    // =========================================================================================
    @Nested
    @DisplayName("C. Post-Logout Session Reuse")
    class PostLogoutSessionReuseTests {

        @Test
        @DisplayName("Logged-out session cannot be reused to access protected resources")
        void postLogout_oldSessionCannotAccessProtectedResources() throws Exception {
            MockHttpSession userSession = new MockHttpSession();
            String clientIp = nextClientIp();

            // 1. Authenticate admin user establishing session
            mockMvc.perform(post("/login")
                            .session(userSession)
                            .param("username", TEST_ADMIN)
                            .param("password", TEST_PASSWORD)
                            .with(csrf())
                            .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                    .andExpect(status().is3xxRedirection());

            // 2. Confirm active session allows access to /admin
            mockMvc.perform(get("/admin").session(userSession))
                    .andExpect(status().isOk())
                    .andExpect(view().name("admin"));

            // 3. Perform valid CSRF-protected logout
            mockMvc.perform(post("/logout")
                            .session(userSession)
                            .with(csrf())
                            .accept(MediaType.TEXT_HTML))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login?logout"));

            // 4. Verify userSession is marked invalid
            assertThat(userSession.isInvalid()).isTrue();

            // 5. Attempt to reuse old session to access protected resources
            // Browser HTML access must be redirected to login
            mockMvc.perform(get("/admin")
                            .session(userSession)
                            .accept(MediaType.TEXT_HTML))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrlPattern("**/login"));

            // API request with old session must be rejected with 401 Unauthorized
            mockMvc.perform(get("/admin")
                            .session(userSession)
                            .accept(MediaType.APPLICATION_JSON))
                    .andExpect(status().isUnauthorized());

            // Root landing page access with old session must be redirected to login
            mockMvc.perform(get("/")
                            .session(userSession)
                            .accept(MediaType.TEXT_HTML))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrlPattern("**/login"));
        }
    }

    // =========================================================================================
    // D. Cross-Session CSRF
    // =========================================================================================
    @Nested
    @DisplayName("D. Cross-Session CSRF")
    class CrossSessionCsrfTests {

        @Test
        @DisplayName("Submitting CSRF token belonging to Session A within Session B is rejected with 403 Forbidden")
        void crossSessionCsrf_submittingTokenFromDifferentSession_rejectedWith403() throws Exception {
            MockHttpSession sessionA = new MockHttpSession();
            MockHttpSession sessionB = new MockHttpSession();
            String clientIp = nextClientIp();

            // 1. Acquire CSRF token bound to Session A
            MvcResult resultA = mockMvc.perform(get("/register").session(sessionA))
                    .andExpect(status().isOk())
                    .andReturn();

            CsrfToken tokenA = (CsrfToken) resultA.getRequest().getAttribute(CsrfToken.class.getName());
            if (tokenA == null) {
                tokenA = (CsrfToken) resultA.getRequest().getAttribute("_csrf");
            }
            assertThat(tokenA).isNotNull();

            // 2. Initialize Session B by requesting /register
            mockMvc.perform(get("/register").session(sessionB))
                    .andExpect(status().isOk());

            // 3. Submit mutation on Session B presenting Session A's CSRF token
            mockMvc.perform(post("/register")
                            .session(sessionB)
                            .param(tokenA.getParameterName(), tokenA.getToken())
                            .param("username", "cross_session_attacker")
                            .param("password", "ComplexPass123!")
                            .param("confirmPassword", "ComplexPass123!")
                            .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                    .andExpect(status().isForbidden());

            // 4. Verify no user was created under the attacker username
            assertThat(userRepository.findByUsername("cross_session_attacker")).isEmpty();
        }
    }

    // =========================================================================================
    // E. Header-Based CSRF
    // =========================================================================================
    @Nested
    @DisplayName("E. Header-Based CSRF")
    class HeaderBasedCsrfTests {

        @Test
        @DisplayName("Submitting valid CSRF token via X-CSRF-TOKEN header succeeds")
        void headerBasedCsrf_submittingTokenViaHeader_succeeds() throws Exception {
            MockHttpSession session = new MockHttpSession();
            String clientIp = nextClientIp();
            String newUsername = "header_csrf_user";

            // 1. Acquire CSRF token bound to session
            MvcResult result = mockMvc.perform(get("/register").session(session))
                    .andExpect(status().isOk())
                    .andReturn();

            CsrfToken token = (CsrfToken) result.getRequest().getAttribute(CsrfToken.class.getName());
            if (token == null) {
                token = (CsrfToken) result.getRequest().getAttribute("_csrf");
            }
            assertThat(token).isNotNull();

            // 2. Submit POST /register with token exclusively in the X-CSRF-TOKEN header (no _csrf form parameter)
            mockMvc.perform(post("/register")
                            .session(session)
                            .header(token.getHeaderName(), token.getToken())
                            .param("username", newUsername)
                            .param("password", "HeaderCsrfPass123!")
                            .param("confirmPassword", "HeaderCsrfPass123!")
                            .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login"));

            // 3. Confirm persistence of the registered account
            assertThat(userRepository.findByUsername(newUsername)).isPresent();
        }
    }

    // =========================================================================================
    // F. Malformed HTTP Basic Authentication
    // =========================================================================================
    @Nested
    @DisplayName("F. Malformed HTTP Basic Authentication")
    class MalformedBasicAuthTests {

        @Test
        @DisplayName("Malformed Basic auth with invalid Base64 content returns 401 Unauthorized without 500 or stack trace")
        void malformedBasicAuth_invalidBase64_returns401Unauthorized() throws Exception {
            MvcResult result = mockMvc.perform(get("/")
                            .header(HttpHeaders.AUTHORIZATION, "Basic @@@NotBase64Content%%%=="))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string("WWW-Authenticate", containsString("Basic")))
                    .andReturn();

            String responseBody = result.getResponse().getContentAsString();
            assertThat(responseBody)
                    .doesNotContain("Exception")
                    .doesNotContain("java.lang")
                    .doesNotContain("org.springframework");
        }

        @Test
        @DisplayName("Malformed Basic auth without colon delimiter returns 401 Unauthorized without 500 or stack trace")
        void malformedBasicAuth_missingColonDelimiter_returns401Unauthorized() throws Exception {
            String encodedNoColon = Base64.getEncoder().encodeToString("username_without_any_colon".getBytes(StandardCharsets.UTF_8));

            MvcResult result = mockMvc.perform(get("/")
                            .header(HttpHeaders.AUTHORIZATION, "Basic " + encodedNoColon))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string("WWW-Authenticate", containsString("Basic")))
                    .andReturn();

            String responseBody = result.getResponse().getContentAsString();
            assertThat(responseBody)
                    .doesNotContain("Exception")
                    .doesNotContain("StringIndexOutOfBoundsException")
                    .doesNotContain("org.springframework");
        }

        @Test
        @DisplayName("Malformed Basic auth with empty credentials (: / :password / username:) returns 401 Unauthorized")
        void malformedBasicAuth_emptyCredentials_returns401Unauthorized() throws Exception {
            String[] rawVariants = {":", ":password", "username:"};

            for (String variant : rawVariants) {
                String encoded = Base64.getEncoder().encodeToString(variant.getBytes(StandardCharsets.UTF_8));

                MvcResult result = mockMvc.perform(get("/")
                                .header(HttpHeaders.AUTHORIZATION, "Basic " + encoded))
                        .andExpect(status().isUnauthorized())
                        .andExpect(header().string("WWW-Authenticate", containsString("Basic")))
                        .andReturn();

                assertThat(result.getResponse().getStatus()).isEqualTo(401);
                String body = result.getResponse().getContentAsString();
                assertThat(body)
                        .doesNotContain("NullPointerException")
                        .doesNotContain("Exception")
                        .doesNotContain("org.springframework");
            }
        }
    }

    // =========================================================================================
    // G. Error Response Information Leakage
    // =========================================================================================
    @Nested
    @DisplayName("G. Error Response Information Leakage")
    class ErrorInformationLeakageTests {

        @Test
        @DisplayName("Authenticated request to unmapped path returns 404 without leaking stack trace, paths, or versions")
        @WithMockUser(username = "safe_user", roles = "USER")
        void unmappedPath_authenticated_returns404WithoutInformationLeakage() throws Exception {
            MvcResult result = mockMvc.perform(get("/nonexistent_endpoint_xyz_98765"))
                    .andExpect(status().isNotFound())
                    .andReturn();

            String body = result.getResponse().getContentAsString();

            // Verify zero stack trace or internal frame disclosure
            assertThat(body).doesNotContain("org.springframework.");
            assertThat(body).doesNotContain("Exception:");
            assertThat(body).doesNotContain("at org.securecode.");

            // Verify zero internal filesystem path disclosure
            assertThat(body).doesNotContain("D:\\");
            assertThat(body).doesNotContain("C:\\");
            assertThat(body).doesNotContain("/home/");

            // Verify zero server version banner disclosure in response headers
            assertThat(result.getResponse().getHeader("Server")).isNull();
        }

        @Test
        @DisplayName("Unauthenticated request to unmapped path is protected without leaking application internals")
        void unmappedPath_unauthenticated_protectedWithoutInformationLeakage() throws Exception {
            MvcResult result = mockMvc.perform(get("/nonexistent_endpoint_xyz_98765").accept(MediaType.TEXT_HTML))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrlPattern("**/login"))
                    .andReturn();

            String body = result.getResponse().getContentAsString();
            assertThat(body).doesNotContain("Exception:");
            assertThat(body).doesNotContain("org.springframework.");
            assertThat(result.getResponse().getHeader("Server")).isNull();
        }

        @Test
        @DisplayName("Unauthenticated request to /error with 404 status renders error without redirecting to login")
        void unauthenticated_errorEndpoint_renders404WithoutLoginRedirect() throws Exception {
            MvcResult result = mockMvc.perform(get("/error").requestAttr("jakarta.servlet.error.status_code", 404))
                    .andExpect(status().isNotFound())
                    .andReturn();

            String body = result.getResponse().getContentAsString();
            assertThat(body).doesNotContain("Exception:");
            assertThat(body).doesNotContain("org.springframework.");
            assertThat(result.getResponse().getHeader("Server")).isNull();
            assertThat(result.getResponse().getRedirectedUrl()).isNull();
        }

        @Test
        @DisplayName("Unauthenticated request to /error endpoint returns error response rather than 302 login redirect")
        void unauthenticated_directErrorEndpoint_returnsWithoutLoginRedirect() throws Exception {
            MvcResult result = mockMvc.perform(get("/error"))
                    .andReturn();

            // Permitting /error ensures the response is not a 302 redirect to /login
            assertThat(result.getResponse().getStatus()).isNotEqualTo(302);
            assertThat(result.getResponse().getRedirectedUrl()).isNull();
        }
    }
}
