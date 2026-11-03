/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.securecode.lab.entity.UserEntity;
import org.securecode.lab.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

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
 * Stage 4 Integration Tests: Role-Based Access Control (RBAC).
 *
 * Verifies unauthenticated access handling, simulated identity boundary enforcement,
 * real database-backed authentication & authorization, and immunity to privilege escalation.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class RbacAuthorizationTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Nested
    @DisplayName("1. Unauthenticated Access Handling")
    class UnauthenticatedAccessTests {

        @Test
        @DisplayName("Unauthenticated browser HTML request to /admin receives 302 Found redirecting to login")
        void unauthenticated_browserAccessToAdmin_redirectsToLogin() throws Exception {
            mockMvc.perform(get("/admin").accept(MediaType.TEXT_HTML))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrlPattern("**/login"));
        }

        @Test
        @DisplayName("Unauthenticated API request to /admin receives 401 Unauthorized via HTTP Basic entry point")
        void unauthenticated_apiAccessToAdmin_returns401Unauthorized() throws Exception {
            mockMvc.perform(get("/admin"))
                    .andExpect(status().isUnauthorized());
        }
    }

    @Nested
    @DisplayName("2. Simulated Identity Authorization Tests (@WithMockUser)")
    class SimulatedIdentityTests {

        @Test
        @WithMockUser(username = "alice", roles = "USER")
        @DisplayName("Simulated ROLE_USER accessing /admin receives 403 Forbidden")
        void simulatedUser_accessToAdmin_returns403Forbidden() throws Exception {
            mockMvc.perform(get("/admin"))
                    .andExpect(status().isForbidden());
        }

        @Test
        @WithMockUser(username = "bob", roles = "ADMIN")
        @DisplayName("Simulated ROLE_ADMIN accessing /admin receives 200 OK and renders admin view")
        void simulatedAdmin_accessToAdmin_returns200Ok() throws Exception {
            mockMvc.perform(get("/admin"))
                    .andExpect(status().isOk())
                    .andExpect(view().name("admin"));
        }

        @Test
        @WithMockUser(username = "alice", roles = "USER")
        @DisplayName("Simulated ROLE_USER accessing ordinary page / receives 200 OK and renders index view")
        void simulatedUser_accessToOrdinaryResource_returns200Ok() throws Exception {
            mockMvc.perform(get("/"))
                    .andExpect(status().isOk())
                    .andExpect(view().name("index"));
        }

        @Test
        @WithMockUser(username = "bob", roles = "ADMIN")
        @DisplayName("Simulated ROLE_ADMIN accessing ordinary page / receives 200 OK and renders index view")
        void simulatedAdmin_accessToOrdinaryResource_returns200Ok() throws Exception {
            mockMvc.perform(get("/"))
                    .andExpect(status().isOk())
                    .andExpect(view().name("index"));
        }
    }

    @Nested
    @Transactional
    @DisplayName("3. Real Database-Backed Authentication & Authorization Integration")
    class RealDatabaseIdentityTests {

        @Test
        @DisplayName("Real database user with ROLE_ADMIN authenticates and accesses /admin with 200 OK")
        void realDatabaseAdmin_canAccessAdminConsole_viaHttpBasic() throws Exception {
            userRepository.save(new UserEntity(
                    "rbac_admin",
                    passwordEncoder.encode("AdminSecret123"),
                    "ROLE_ADMIN",
                    true
            ));

            mockMvc.perform(get("/admin").with(httpBasic("rbac_admin", "AdminSecret123")))
                    .andExpect(status().isOk())
                    .andExpect(view().name("admin"));
        }

        @Test
        @DisplayName("Real database user with ROLE_USER authenticates and is denied /admin with 403 Forbidden")
        void realDatabaseUser_deniedAdminConsole_viaHttpBasic() throws Exception {
            userRepository.save(new UserEntity(
                    "rbac_user",
                    passwordEncoder.encode("UserSecret123"),
                    "ROLE_USER",
                    true
            ));

            mockMvc.perform(get("/admin").with(httpBasic("rbac_user", "UserSecret123")))
                    .andExpect(status().isForbidden());
        }

        @Test
        @DisplayName("Public registration ignores injected role parameter, assigns ROLE_USER, and denies /admin")
        void publicRegistration_cannotGrantAdminRole_evenWithInjectedRoleParameter() throws Exception {
            String username = "escalation_attacker";
            String rawPassword = "AttackerPassword123";

            // Submit registration attempting to inject role=ROLE_ADMIN
            mockMvc.perform(post("/register")
                            .param("username", username)
                            .param("password", rawPassword)
                            .param("confirmPassword", rawPassword)
                            .param("role", "ROLE_ADMIN")
                            .with(csrf())
                            .with(req -> { req.setRemoteAddr("10.30.1.1"); return req; }))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login"));

            // Verify database record has server-assigned ROLE_USER, NOT ROLE_ADMIN
            Optional<UserEntity> savedUser = userRepository.findByUsername(username);
            assertThat(savedUser).isPresent();
            assertThat(savedUser.get().getRole()).isEqualTo("ROLE_USER");

            // Verify newly registered user is denied /admin with 403 Forbidden
            mockMvc.perform(get("/admin").with(httpBasic(username, rawPassword)))
                    .andExpect(status().isForbidden());

            // Verify newly registered user can access ordinary / page with 200 OK
            mockMvc.perform(get("/").with(httpBasic(username, rawPassword)))
                    .andExpect(status().isOk());
        }
    }

}
