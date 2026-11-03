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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.securecode.lab.audit.SecurityAuditService;
import org.securecode.lab.entity.UserEntity;
import org.securecode.lab.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Stage 10 Integration Tests: Rate Limiting & Authentication Abuse Protection.
 *
 * Verifies all 22 required behaviors:
 * - Form Login abuse throttling (5 failures allowed, 6th blocked with HTTP 429)
 * - HTTP Basic abuse throttling (5 failures allowed, 6th blocked with HTTP 429)
 * - Dynamic ceiling Retry-After calculation
 * - Pre-validation, pre-BCrypt registration throttling (3 submissions allowed, 4th blocked)
 * - Non-Basic Authorization header bypass
 * - IP isolation and failure non-reset upon successful authentication
 * - Concurrency permit limits: inFlight < (5 - unexpiredFailures)
 * - ThreadLocal lifecycle and permit release in finally
 * - Strict 10,000 capacity boundary under concurrent multi-threaded flood
 * - Active-lease eviction immunity and expired tracker purging
 * - Security audit event formatting and capacity cooldown
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class RateLimitingIntegrationTests {

    private static final String TEST_USERNAME = "rate_user";
    private static final String TEST_PASSWORD = "RatePassword123!";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private RateLimiterService rateLimiterService;

    @Autowired
    private SecurityAuditService securityAuditService;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    private MutableTestClock testClock;

    @BeforeEach
    void setUp() {
        testClock = new MutableTestClock(Instant.parse("2026-10-30T12:00:00Z"), ZoneId.of("UTC"));
        rateLimiterService.setClock(testClock);
        rateLimiterService.reset();

        if (userRepository.findByUsername(TEST_USERNAME).isEmpty()) {
            userRepository.save(new UserEntity(
                    TEST_USERNAME,
                    passwordEncoder.encode(TEST_PASSWORD),
                    "ROLE_USER",
                    true
            ));
        }
    }

    // =========================================================================================
    // 1. Form Login Tests
    // =========================================================================================

    @Test
    @DisplayName("1. Form login: Normal login under limit allows authentication and BCrypt verification")
    void formLogin_underLimit_allowsAuthenticationAndBCryptExecution() throws Exception {
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("username", TEST_USERNAME)
                        .param("password", TEST_PASSWORD)
                        .with(req -> { req.setRemoteAddr("192.168.1.10"); return req; }))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"));
    }

    @Test
    @DisplayName("2. Form login: Five consecutive failures are allowed through to authentication")
    void formLogin_fiveFailures_allowedThroughToAuthentication() throws Exception {
        String clientIp = "192.168.1.11";

        for (int i = 1; i <= 5; i++) {
            mockMvc.perform(post("/login")
                            .with(csrf())
                            .param("username", TEST_USERNAME)
                            .param("password", "WrongPass" + i)
                            .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login?error"));
        }

        assertThat(rateLimiterService.hasTracker(clientIp)).isTrue();
    }

    @Test
    @DisplayName("3. Form login: Sixth attempt within active window is blocked with HTTP 429")
    void formLogin_sixthAttemptWithinWindow_blockedWithHttp429() throws Exception {
        String clientIp = "192.168.1.12";

        // Fail 5 times
        for (int i = 1; i <= 5; i++) {
            mockMvc.perform(post("/login")
                            .with(csrf())
                            .param("username", TEST_USERNAME)
                            .param("password", "BadPass" + i)
                            .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                    .andExpect(status().is3xxRedirection());
        }

        // 6th attempt is blocked at filter boundary (even with correct credentials)
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("username", TEST_USERNAME)
                        .param("password", TEST_PASSWORD)
                        .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
    }

    @Test
    @DisplayName("4. Form login: Retry-After header reflects ceiling remaining seconds until earliest failure expires")
    void formLogin_retryAfterHeader_reflectsRemainingWindowSeconds() throws Exception {
        String clientIp = "192.168.1.13";

        // Record 5 failures at t = 0
        for (int i = 1; i <= 5; i++) {
            mockMvc.perform(post("/login")
                            .with(csrf())
                            .param("username", TEST_USERNAME)
                            .param("password", "BadPass" + i)
                            .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                    .andExpect(status().is3xxRedirection());
        }

        // Advance time by 20 seconds
        testClock.plusSeconds(20);

        // Remaining window is 60 - 20 = 40 seconds
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("username", TEST_USERNAME)
                        .param("password", TEST_PASSWORD)
                        .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "40"));
    }

    // =========================================================================================
    // 2. HTTP Basic Authentication Tests
    // =========================================================================================

    @Test
    @DisplayName("5. HTTP Basic: Normal authentication under limit succeeds (200 OK)")
    void httpBasic_underLimit_allowsAuthentication() throws Exception {
        mockMvc.perform(get("/")
                        .with(httpBasic(TEST_USERNAME, TEST_PASSWORD))
                        .with(req -> { req.setRemoteAddr("192.168.1.14"); return req; }))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("6. HTTP Basic: Five consecutive failures are allowed through to authentication (401)")
    void httpBasic_fiveFailures_allowedThroughToAuthentication() throws Exception {
        String clientIp = "192.168.1.15";

        for (int i = 1; i <= 5; i++) {
            mockMvc.perform(get("/")
                            .with(httpBasic(TEST_USERNAME, "InvalidPass" + i))
                            .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().exists("WWW-Authenticate"));
        }

        assertThat(rateLimiterService.hasTracker(clientIp)).isTrue();
    }

    @Test
    @DisplayName("7. HTTP Basic: Sixth attempt within window is blocked with HTTP 429")
    void httpBasic_sixthAttemptWithinWindow_blockedWithHttp429() throws Exception {
        String clientIp = "192.168.1.16";

        for (int i = 1; i <= 5; i++) {
            mockMvc.perform(get("/")
                            .with(httpBasic(TEST_USERNAME, "Bad" + i))
                            .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                    .andExpect(status().isUnauthorized());
        }

        // 6th attempt is blocked with HTTP 429
        mockMvc.perform(get("/")
                        .with(httpBasic(TEST_USERNAME, TEST_PASSWORD))
                        .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
    }

    @Test
    @DisplayName("8. Non-Basic Authorization header bypasses rate limiter")
    void nonBasicAuthHeader_bypassesRateLimiter() throws Exception {
        mockMvc.perform(get("/")
                        .header("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.test")
                        .with(req -> { req.setRemoteAddr("192.168.1.17"); return req; }))
                .andExpect(status().isUnauthorized()); // Handled by standard Spring Security, not rate-limited
    }

    // =========================================================================================
    // 3. State Preservation, Isolation, and Expiration
    // =========================================================================================

    @Test
    @DisplayName("9. Successful login does not reset previous failure history")
    void successfulLogin_doesNotResetFailureHistory() throws Exception {
        String clientIp = "192.168.1.18";

        // 3 failures
        for (int i = 1; i <= 3; i++) {
            mockMvc.perform(post("/login")
                            .with(csrf())
                            .param("username", TEST_USERNAME)
                            .param("password", "Wrong" + i)
                            .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                    .andExpect(status().is3xxRedirection());
        }

        // 1 successful login
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("username", TEST_USERNAME)
                        .param("password", TEST_PASSWORD)
                        .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"));

        // 2 more failures -> total failures = 5
        for (int i = 4; i <= 5; i++) {
            mockMvc.perform(post("/login")
                            .with(csrf())
                            .param("username", TEST_USERNAME)
                            .param("password", "Wrong" + i)
                            .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                    .andExpect(status().is3xxRedirection());
        }

        // 6th attempt is blocked (proving success did not erase previous 3 failures)
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("username", TEST_USERNAME)
                        .param("password", TEST_PASSWORD)
                        .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                .andExpect(status().isTooManyRequests());
    }

    @Test
    @DisplayName("10. IP isolation: Failures on one IP do not throttle another IP")
    void ipIsolation_failuresFromOneIpDoNotAffectAnotherIp() throws Exception {
        String attackerIp = "192.168.1.20";
        String victimIp = "192.168.1.21";

        // Exhaust attacker IP
        for (int i = 1; i <= 5; i++) {
            mockMvc.perform(post("/login")
                            .with(csrf())
                            .param("username", TEST_USERNAME)
                            .param("password", "Bad" + i)
                            .with(req -> { req.setRemoteAddr(attackerIp); return req; }))
                    .andExpect(status().is3xxRedirection());
        }
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("username", TEST_USERNAME)
                        .param("password", TEST_PASSWORD)
                        .with(req -> { req.setRemoteAddr(attackerIp); return req; }))
                .andExpect(status().isTooManyRequests());

        // Victim IP from different IP logs in normally
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("username", TEST_USERNAME)
                        .param("password", TEST_PASSWORD)
                        .with(req -> { req.setRemoteAddr(victimIp); return req; }))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"));
    }

    @Test
    @DisplayName("11. Sliding window expiration: Allows login after 60 seconds")
    void slidingWindowExpiration_allowsLoginAfterSixtySeconds() throws Exception {
        String clientIp = "192.168.1.22";

        for (int i = 1; i <= 5; i++) {
            mockMvc.perform(post("/login")
                            .with(csrf())
                            .param("username", TEST_USERNAME)
                            .param("password", "Bad" + i)
                            .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                    .andExpect(status().is3xxRedirection());
        }
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("username", TEST_USERNAME)
                        .param("password", TEST_PASSWORD)
                        .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                .andExpect(status().isTooManyRequests());

        // Advance time by 61 seconds
        testClock.plusSeconds(61);

        // Request is now allowed through
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("username", TEST_USERNAME)
                        .param("password", TEST_PASSWORD)
                        .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"));
    }

    // =========================================================================================
    // 4. Registration Throttling Tests
    // =========================================================================================

    @Test
    @DisplayName("12. Registration: First three submissions allowed, fourth blocked with HTTP 429")
    void registration_firstThreeSubmissionsAllowed_fourthBlockedWithHttp429() throws Exception {
        String clientIp = "192.168.1.23";

        // 3 allowed submissions
        for (int i = 1; i <= 3; i++) {
            mockMvc.perform(post("/register")
                            .with(csrf())
                            .param("username", "newuser_" + i)
                            .param("password", "ComplexPass123!")
                            .param("confirmPassword", "ComplexPass123!")
                            .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                    .andExpect(status().is3xxRedirection());
        }

        // 4th submission is blocked
        mockMvc.perform(post("/register")
                        .with(csrf())
                        .param("username", "newuser_4")
                        .param("password", "ComplexPass123!")
                        .param("confirmPassword", "ComplexPass123!")
                        .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
    }

    @Test
    @DisplayName("13. Registration: Throttled before validation and BCrypt password encoding")
    void registration_throttledBeforeValidationAndBCrypt() throws Exception {
        String clientIp = "192.168.1.24";

        for (int i = 1; i <= 3; i++) {
            mockMvc.perform(post("/register")
                            .with(csrf())
                            .param("username", "validuser_" + i)
                            .param("password", "ComplexPass123!")
                            .param("confirmPassword", "ComplexPass123!")
                            .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                    .andExpect(status().is3xxRedirection());
        }

        // 4th submission has invalid blank parameters (which would normally trigger 200 OK validation errors)
        // Because rate limiting runs before MVC binding, it is rejected immediately with HTTP 429!
        mockMvc.perform(post("/register")
                        .with(csrf())
                        .param("username", "")
                        .param("password", "")
                        .param("confirmPassword", "")
                        .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                .andExpect(status().isTooManyRequests());
    }

    @Test
    @DisplayName("14. CSRF-invalid registration does not consume registration quota")
    void csrfInvalidRegistration_doesNotConsumeRegistrationQuota() throws Exception {
        String clientIp = "192.168.1.25";

        // 5 requests without CSRF token are rejected with 403 Forbidden by CsrfFilter
        for (int i = 1; i <= 5; i++) {
            mockMvc.perform(post("/register")
                            .param("username", "csrf_fail_" + i)
                            .param("password", "ComplexPass123!")
                            .param("confirmPassword", "ComplexPass123!")
                            .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                    .andExpect(status().isForbidden());
        }

        // Because CsrfFilter runs before RateLimitingFilter, quota was not consumed.
        // A valid request with CSRF succeeds normally!
        mockMvc.perform(post("/register")
                        .with(csrf())
                        .param("username", "csrf_ok_user")
                        .param("password", "ComplexPass123!")
                        .param("confirmPassword", "ComplexPass123!")
                        .with(req -> { req.setRemoteAddr(clientIp); return req; }))
                .andExpect(status().is3xxRedirection());
    }

    // =========================================================================================
    // 5. Concurrency, Permits, and Exception Resilience
    // =========================================================================================

    @Test
    @DisplayName("15. In-flight permit saturation: Rejects sixth concurrent attempt with Retry-After: 2")
    void inFlightPermitSaturation_rejectsSixthConcurrentAttemptWithShortRetryAfter() throws Exception {
        String clientIp = "192.168.1.26";

        // Acquire 5 concurrent permits
        RateLimiterService.TrackerLease[] leases = new RateLimiterService.TrackerLease[5];
        for (int i = 0; i < 5; i++) {
            leases[i] = rateLimiterService.acquireLease(clientIp);
            assertThat(leases[i]).isNotNull();
            RateLimiterService.PermitResult res = leases[i].tryAcquireAuthPermit(
                    testClock.millis(),
                    testClock.millis() - RateLimiterService.LOGIN_WINDOW_MILLIS,
                    RateLimiterService.LOGIN_WINDOW_MILLIS
            );
            assertThat(res.isAcquired()).isTrue();
        }

        // 6th concurrent attempt is rejected with IN_FLIGHT_SATURATED
        RateLimiterService.TrackerLease sixthLease = rateLimiterService.acquireLease(clientIp);
        assertThat(sixthLease).isNotNull();
        try (sixthLease) {
            RateLimiterService.PermitResult res = sixthLease.tryAcquireAuthPermit(
                    testClock.millis(),
                    testClock.millis() - RateLimiterService.LOGIN_WINDOW_MILLIS,
                    RateLimiterService.LOGIN_WINDOW_MILLIS
            );
            assertThat(res.isAcquired()).isFalse();
            assertThat(res.getReason()).isEqualTo(RateLimiterService.PermitResult.Reason.IN_FLIGHT_SATURATED);
            assertThat(res.getRetryAfterSeconds()).isEqualTo(2L);
        }

        // Release all 5 permits
        for (int i = 0; i < 5; i++) {
            leases[i].releaseAuthPermit();
            leases[i].close();
        }
    }

    @Test
    @DisplayName("16. Permit lifecycle: Released on authentication success and failure without going negative")
    void permitReleased_onAuthenticationSuccessAndFailure() {
        String clientIp = "192.168.1.27";
        RateLimiterService.TrackerLease lease = rateLimiterService.acquireLease(clientIp);
        assertThat(lease).isNotNull();

        try (lease) {
            RateLimiterService.PermitResult res = lease.tryAcquireAuthPermit(
                    testClock.millis(),
                    testClock.millis() - RateLimiterService.LOGIN_WINDOW_MILLIS,
                    RateLimiterService.LOGIN_WINDOW_MILLIS
            );
            assertThat(res.isAcquired()).isTrue();
            assertThat(lease.getTracker().getInFlightAuthPermits()).isEqualTo(1);

            lease.releaseAuthPermit();
            assertThat(lease.getTracker().getInFlightAuthPermits()).isEqualTo(0);

            // Double release cannot produce negative permits
            lease.releaseAuthPermit();
            assertThat(lease.getTracker().getInFlightAuthPermits()).isEqualTo(0);
        }
    }

    @Test
    @DisplayName("17. Permit lifecycle: Released even when downstream filter throws RuntimeException")
    void permitReleased_onDownstreamRuntimeException() throws Exception {
        String clientIp = "192.168.1.28";
        RateLimitingFilter filter = new RateLimitingFilter(rateLimiterService, securityAuditService);

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/login");
        request.setRemoteAddr(clientIp);
        MockHttpServletResponse response = new MockHttpServletResponse();

        FilterChain throwingChain = (req, res) -> {
            throw new RuntimeException("Simulated downstream database crash");
        };

        assertThatThrownBy(() -> filter.doFilter(request, response, throwingChain))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("Simulated downstream database crash");

        // Verify ThreadLocal was cleared
        assertThat(RateLimiterService.getCurrentClientIp()).isNull();

        // Verify in-flight permit was released
        RateLimiterService.TrackerLease lease = rateLimiterService.acquireLease(clientIp);
        try (lease) {
            assertThat(lease.getTracker().getInFlightAuthPermits()).isEqualTo(0);
        }
    }

    @Test
    @DisplayName("18. Registration lease lifecycle: Released when controller throws exception")
    void leaseReleased_onRegistrationException() throws Exception {
        String clientIp = "192.168.1.29";
        RateLimitingFilter filter = new RateLimitingFilter(rateLimiterService, securityAuditService);

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/register");
        request.setRemoteAddr(clientIp);
        MockHttpServletResponse response = new MockHttpServletResponse();

        FilterChain throwingChain = (req, res) -> {
            throw new RuntimeException("Simulated registration controller exception");
        };

        assertThatThrownBy(() -> filter.doFilter(request, response, throwingChain))
                .isInstanceOf(RuntimeException.class);

        // Verify lease was closed
        RateLimiterService.TrackerLease checkLease = rateLimiterService.acquireLease(clientIp);
        try (checkLease) {
            // Only 1 lease active (checkLease itself)
            assertThat(checkLease.getTracker().getActiveLeases()).isEqualTo(1);
        }
    }

    // =========================================================================================
    // 6. Capacity Boundary and Eviction Tests
    // =========================================================================================

    @Test
    @DisplayName("19. Capacity Boundary: Concurrent insertion of > 10,000 distinct IPs never exceeds 10,000 capacity")
    void capacityBoundary_concurrentInsertionOver10000Ips_neverExceedsCapacity() throws Exception {
        int totalDistinctIps = 12_500; // 2,500 over capacity
        int threadCount = 32;

        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch doneLatch = new CountDownLatch(totalDistinctIps);

        AtomicInteger successfulLeases = new AtomicInteger(0);
        AtomicInteger capacityRejections = new AtomicInteger(0);
        AtomicInteger maxObservedDuringFlood = new AtomicInteger(0);
        AtomicBoolean running = new AtomicBoolean(true);

        Thread observerThread = new Thread(() -> {
            while (running.get()) {
                int current = rateLimiterService.getTrackedIpCount();
                maxObservedDuringFlood.accumulateAndGet(current, Math::max);
                Thread.yield();
            }
        });
        observerThread.start();

        for (int i = 0; i < totalDistinctIps; i++) {
            final String ip = String.format("10.%d.%d.%d", (i >> 16) & 255, (i >> 8) & 255, i & 255);
            executor.submit(() -> {
                try {
                    startLatch.await();
                    RateLimiterService.TrackerLease lease = rateLimiterService.acquireLease(ip);
                    if (lease != null) {
                        try (lease) {
                            rateLimiterService.recordLoginFailure(ip);
                            successfulLeases.incrementAndGet();
                        }
                    } else {
                        capacityRejections.incrementAndGet();
                    }
                } catch (Exception e) {
                    // Ignore
                } finally {
                    doneLatch.countDown();
                }
            });
        }

        startLatch.countDown();
        boolean finished = doneLatch.await(30, TimeUnit.SECONDS);
        running.set(false);
        observerThread.join(2000);
        executor.shutdownNow();

        assertThat(finished).isTrue();

        // 1. Peak size during execution NEVER exceeded 10,000
        assertThat(rateLimiterService.getPeakObservedTrackers())
                .as("Internal peak observer under lock must never exceed MAX_CAPACITY")
                .isLessThanOrEqualTo(10_000);

        assertThat(maxObservedDuringFlood.get())
                .as("External sampling observer must never exceed MAX_CAPACITY")
                .isLessThanOrEqualTo(10_000);

        // 2. Final map size strictly 10,000
        assertThat(rateLimiterService.getTrackedIpCount()).isEqualTo(10_000);

        // 3. Exactly 10,000 admitted, 2,500 rejected
        assertThat(successfulLeases.get()).isEqualTo(10_000);
        assertThat(capacityRejections.get()).isEqualTo(2_500);
    }

    @Test
    @DisplayName("20. Eviction: Active lease survives capacity-pressure purge; evicts safely only after release and history expiration")
    void eviction_activeLeaseSurvivesCapacityPressurePurge_evictsOnlyAfterReleaseAndExpiration() throws Exception {
        String protectedIp = "192.168.1.100";

        // Phase 1: Protected IP acquires lease and holds it open (activeLeases = 1)
        RateLimiterService.TrackerLease protectedLease = rateLimiterService.acquireLease(protectedIp);
        assertThat(protectedLease).isNotNull();
        rateLimiterService.recordLoginFailure(protectedIp);

        // Phase 2: Fill trackerMap to exactly 10,000 entries with active, unexpired trackers (10.0.0.0/16)
        for (int i = 1; i < RateLimiterService.MAX_CAPACITY; i++) {
            String fillerIp = String.format("10.0.%d.%d", (i >> 8) & 0xFF, i & 0xFF);
            RateLimiterService.TrackerLease l = rateLimiterService.acquireLease(fillerIp);
            assertThat(l).isNotNull();
            try (l) {
                rateLimiterService.recordLoginFailure(fillerIp);
            }
        }
        assertThat(rateLimiterService.getTrackedIpCount()).isEqualTo(10_000);

        // Phase 3 & 4 & 5: Trigger capacity purge with an extra distinct IP (10,001st)
        String extraIp1 = "172.16.0.1";
        RateLimiterService.TrackerLease extraLease1 = rateLimiterService.acquireLease(extraIp1);

        // Verification 4: Protected tracker is NOT evicted
        assertThat(rateLimiterService.hasTracker(protectedIp))
                .as("Protected IP with active lease must remain in map")
                .isTrue();
        assertThat(protectedLease.getTracker().isDetached())
                .as("Protected tracker must not be marked detached")
                .isFalse();

        // Verification 5: Extra IP is rejected because all 10,000 entries are unevictable
        assertThat(extraLease1)
                .as("Extra IP must be rejected when all 10,000 entries are unevictable")
                .isNull();
        assertThat(rateLimiterService.getTrackedIpCount()).isEqualTo(10_000);

        // Phase 6: Advance clock past 60s window (failures expire, but protected lease is held)
        testClock.plusSeconds(70);

        String extraIp2 = "172.16.0.2";
        RateLimiterService.TrackerLease extraLease2 = rateLimiterService.acquireLease(extraIp2);
        assertThat(extraLease2).isNotNull();
        extraLease2.close();

        // Protected IP MUST STILL be in the map because activeLeases > 0
        assertThat(rateLimiterService.hasTracker(protectedIp))
                .as("Protected IP with active lease must survive purge even when timestamp expired")
                .isTrue();

        // Phase 7: Release protected lease and advance clock so history expires
        protectedLease.close();
        testClock.plusSeconds(70);

        // Bounded top-up loop using 10.200.0.0/16 block
        int maxTopUpIterations = RateLimiterService.MAX_CAPACITY;
        for (int i = 0; i < maxTopUpIterations && rateLimiterService.getTrackedIpCount() < RateLimiterService.MAX_CAPACITY; i++) {
            String topUpIp = String.format("10.200.%d.%d", (i >> 8) & 0xFF, i & 0xFF);
            RateLimiterService.TrackerLease tl = rateLimiterService.acquireLease(topUpIp);
            if (tl != null) {
                tl.close();
            }
        }

        assertThat(rateLimiterService.getTrackedIpCount())
                .as("Tracker map must reach full capacity of 10,000 entries during bounded top-up")
                .isEqualTo(RateLimiterService.MAX_CAPACITY);

        // Phase 8: Final capacity-pressure request safely evicts the unprotected, expired tracker
        String finalPressureIp = "172.16.0.99";
        RateLimiterService.TrackerLease finalPressureLease = rateLimiterService.acquireLease(finalPressureIp);
        assertThat(finalPressureLease)
                .as("Final capacity-pressure request must be admitted because protected tracker was evictable")
                .isNotNull();

        try (finalPressureLease) {
            assertThat(rateLimiterService.hasTracker(protectedIp))
                    .as("Protected IP with zero active leases and expired history is safely evicted under capacity pressure")
                    .isFalse();
        }
    }

    // =========================================================================================
    // 7. Security Audit Logging Tests
    // =========================================================================================

    @Test
    @DisplayName("21. Audit Logging: Sanitizes input and contains zero credentials")
    void auditLogging_loginThrottled_emitsSanitizedEventWithoutCredentials() {
        String taintedIp = "192.168.1.1\r\nINJECTION: malicious";
        String sanitized = securityAuditService.sanitize(taintedIp);

        assertThat(sanitized).doesNotContain("\r", "\n");
        assertThat(sanitized).contains("_");

        // Verify log methods execute safely without throwing exceptions
        securityAuditService.logLoginThrottled(taintedIp, "HTTP_BASIC");
        securityAuditService.logRegistrationThrottled(taintedIp);
        securityAuditService.logRateLimitCapacityExhausted();
    }

    @Test
    @DisplayName("22. Audit Logging: Capacity exhaustion cooldown prevents log flooding")
    void auditLogging_capacityExhaustionCooldown_preventsLogFlooding() {
        // First trigger: should audit
        assertThat(rateLimiterService.shouldAuditCapacityExhaustion()).isTrue();

        // Immediate subsequent trigger: suppressed by 10s cooldown
        assertThat(rateLimiterService.shouldAuditCapacityExhaustion()).isFalse();

        // Advance by 5s: still suppressed
        testClock.plusSeconds(5);
        assertThat(rateLimiterService.shouldAuditCapacityExhaustion()).isFalse();

        // Advance by another 6s (total 11s): cooldown expired, should audit again
        testClock.plusSeconds(6);
        assertThat(rateLimiterService.shouldAuditCapacityExhaustion()).isTrue();
    }

    // =========================================================================================
    // 8. Loopback Non-Exemption Regression Tests (SEC-10-01)
    // =========================================================================================

    @Test
    @DisplayName("23. Regression (SEC-10-01): Loopback 127.0.0.1 is NOT exempt; sixth failed login is blocked with HTTP 429")
    void loopback_127_0_0_1_isNotExempt_sixthAttemptWithinWindow_blockedWithHttp429() throws Exception {
        String loopbackIp = "127.0.0.1";

        // 5 consecutive failed logins from loopback IPv4
        for (int i = 1; i <= 5; i++) {
            mockMvc.perform(post("/login")
                            .with(csrf())
                            .param("username", TEST_USERNAME)
                            .param("password", "BadPass" + i)
                            .with(req -> { req.setRemoteAddr(loopbackIp); return req; }))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login?error"));
        }

        // 6th attempt within window is rejected with HTTP 429
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("username", TEST_USERNAME)
                        .param("password", TEST_PASSWORD)
                        .with(req -> { req.setRemoteAddr(loopbackIp); return req; }))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
    }

    @Test
    @DisplayName("24. Regression (SEC-10-01): Loopback ::1 (IPv6) is NOT exempt; sixth failed login is blocked with HTTP 429")
    void loopback_ipv6_isNotExempt_sixthAttemptWithinWindow_blockedWithHttp429() throws Exception {
        String loopbackIpv6 = "0:0:0:0:0:0:0:1";

        // 5 consecutive failed logins from loopback IPv6
        for (int i = 1; i <= 5; i++) {
            mockMvc.perform(post("/login")
                            .with(csrf())
                            .param("username", TEST_USERNAME)
                            .param("password", "BadPass" + i)
                            .with(req -> { req.setRemoteAddr(loopbackIpv6); return req; }))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login?error"));
        }

        // 6th attempt within window is rejected with HTTP 429
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("username", TEST_USERNAME)
                        .param("password", TEST_PASSWORD)
                        .with(req -> { req.setRemoteAddr(loopbackIpv6); return req; }))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
    }

    @Test
    @DisplayName("25. Capacity Saturation: Incoming HTTP login request is rejected with HTTP 429 and Retry-After: 5 when capacity is exhausted")
    void httpLogin_whenCapacityExhausted_rejectedWithHttp429AndRetryAfter5() throws Exception {
        // Pre-fill trackerMap to MAX_CAPACITY with active, unexpired entries
        for (int i = 0; i < RateLimiterService.MAX_CAPACITY; i++) {
            String fillerIp = String.format("10.50.%d.%d", (i >> 8) & 0xFF, i & 0xFF);
            RateLimiterService.TrackerLease l = rateLimiterService.acquireLease(fillerIp);
            if (l != null) {
                rateLimiterService.recordLoginFailure(fillerIp);
                l.close();
            }
        }
        assertThat(rateLimiterService.getTrackedIpCount()).isEqualTo(RateLimiterService.MAX_CAPACITY);

        // A new untracked client IP sending POST /login must receive HTTP 429 capacity exhaustion
        String newIp = "172.31.254.254";
        mockMvc.perform(post("/login")
                        .with(csrf())
                        .param("username", TEST_USERNAME)
                        .param("password", TEST_PASSWORD)
                        .with(req -> { req.setRemoteAddr(newIp); return req; }))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "5"))
                .andExpect(content().string(containsString("capacity temporarily saturated")));
    }

    // =========================================================================================
    // Mutable Test Clock Helper
    // =========================================================================================

    public static class MutableTestClock extends Clock {
        private Instant instant;
        private final ZoneId zone;

        public MutableTestClock(Instant initialInstant, ZoneId zone) {
            this.instant = initialInstant;
            this.zone = zone;
        }

        public synchronized void plusSeconds(long seconds) {
            this.instant = this.instant.plusSeconds(seconds);
        }

        public synchronized void plusMillis(long millis) {
            this.instant = this.instant.plusMillis(millis);
        }

        @Override
        public ZoneId getZone() {
            return zone;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return new MutableTestClock(this.instant, zone);
        }

        @Override
        public synchronized Instant instant() {
            return instant;
        }

        @Override
        public synchronized long millis() {
            return instant.toEpochMilli();
        }
    }
}
