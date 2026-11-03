/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.securecode.lab.entity.UserEntity;
import org.securecode.lab.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

/**
 * Top-level integration test suite for the SecureCode Lab application.
 *
 * Independently validates application context initialization, unauthenticated request
 * content negotiation (browser redirects vs. API challenge), authenticated homepage
 * view rendering, and database-backed credential verification.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class SecureCodeLabApplicationTests {

    private static final String APP_TEST_USER = "app_test_analyst";
    private static final String APP_TEST_PASSWORD = "AnalystPass_2026!";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ApplicationContext applicationContext;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @BeforeEach
    void setUpTestIdentity() {
        if (userRepository.findByUsername(APP_TEST_USER).isEmpty()) {
            userRepository.save(new UserEntity(
                    APP_TEST_USER,
                    passwordEncoder.encode(APP_TEST_PASSWORD),
                    "ROLE_USER",
                    true
            ));
        }
    }

    @Test
    @DisplayName("1. Application bootstrap: Spring context loads successfully with core beans initialized")
    void contextLoads_andSecurityComponentsInitialized() {
        assertThat(applicationContext).isNotNull();
        assertThat(mockMvc).isNotNull();
        assertThat(userRepository).isNotNull();
        assertThat(passwordEncoder).isNotNull();

        // Verify development seed runner is strictly excluded outside of 'dev' profile
        assertThat(applicationContext.getBeansOfType(org.securecode.lab.bootstrap.DevelopmentDataInitializer.class))
                .as("DevelopmentDataInitializer must only be loaded under @Profile('dev')")
                .isEmpty();
    }

    @Nested
    @DisplayName("2. Unauthenticated Request Routing & Content Negotiation")
    class UnauthenticatedRoutingTests {

        @Test
        @DisplayName("Unauthenticated browser HTML request (text/html) receives 302 Found redirect to login page")
        void unauthenticatedBrowserRequest_redirectsToLoginPage() throws Exception {
            mockMvc.perform(get("/").accept(MediaType.TEXT_HTML))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrlPattern("**/login"));
        }

        @Test
        @DisplayName("Unauthenticated API request (application/json) receives 401 Unauthorized with Basic challenge")
        void unauthenticatedApiRequest_returns401WithBasicChallenge() throws Exception {
            mockMvc.perform(get("/").accept(MediaType.APPLICATION_JSON))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, containsString("Basic")));
        }
    }

    @Nested
    @DisplayName("3. Authenticated Navigation & View Template Resolution")
    class AuthenticatedNavigationTests {

        @Test
        @WithMockUser(username = "analyst_user", roles = {"USER"})
        @DisplayName("Authenticated user accessing root path receives 200 OK and renders the 'index' view template")
        void authenticatedUser_accessesRootAndRendersIndexView() throws Exception {
            mockMvc.perform(get("/"))
                    .andExpect(status().isOk())
                    .andExpect(view().name("index"));
        }
    }

    @Nested
    @DisplayName("4. Database-Backed Credential Authentication Flow")
    class CredentialAuthenticationFlowTests {

        @Test
        @DisplayName("Valid database credentials via HTTP Basic successfully authenticate and access root (200 OK)")
        void validCredentials_authenticateViaHttpBasic_andReturn200() throws Exception {
            mockMvc.perform(get("/").with(httpBasic(APP_TEST_USER, APP_TEST_PASSWORD)))
                    .andExpect(status().isOk())
                    .andExpect(view().name("index"));
        }

        @Test
        @DisplayName("Invalid password via HTTP Basic receives 401 Unauthorized")
        void invalidCredentials_rejectedWith401Unauthorized() throws Exception {
            mockMvc.perform(get("/").with(httpBasic(APP_TEST_USER, "WrongPassword_999!")))
                    .andExpect(status().isUnauthorized());
        }
    }

}
