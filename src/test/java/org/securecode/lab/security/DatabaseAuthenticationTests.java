/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.securecode.lab.entity.UserEntity;
import org.securecode.lab.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Integration tests verifying the authentic database-backed authentication path.
 *
 * Confirms that credentials pass through Spring Security's filter chain,
 * are resolved by DatabaseUserDetailsService, and verified against BCrypt hashes by PasswordEncoder.
 */
@SpringBootTest
@AutoConfigureMockMvc
class DatabaseAuthenticationTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @BeforeEach
    void setUp() {
        if (userRepository.findByUsername("dbuser").isEmpty()) {
            userRepository.save(new UserEntity(
                    "dbuser",
                    passwordEncoder.encode("secret123"),
                    "ROLE_USER",
                    true
            ));
        }

        if (userRepository.findByUsername("disableduser").isEmpty()) {
            userRepository.save(new UserEntity(
                    "disableduser",
                    passwordEncoder.encode("secret123"),
                    "ROLE_USER",
                    false
            ));
        }
    }

    @Test
    @DisplayName("Valid database credentials authenticate successfully via HTTP Basic returning 200 OK")
    void validDatabaseCredentials_authenticatesSuccessfully_returns200() throws Exception {
        this.mockMvc.perform(get("/").with(httpBasic("dbuser", "secret123")))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("Incorrect password for existing database user fails returning 401 Unauthorized")
    void invalidPassword_failsAuthentication_returns401() throws Exception {
        this.mockMvc.perform(get("/").with(httpBasic("dbuser", "wrongpassword")))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Nonexistent username fails authentication returning 401 Unauthorized")
    void nonExistentUser_failsAuthentication_returns401() throws Exception {
        this.mockMvc.perform(get("/").with(httpBasic("ghostuser", "secret123")))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Disabled database user fails authentication returning 401 Unauthorized")
    void disabledUser_failsAuthentication_returns401() throws Exception {
        this.mockMvc.perform(get("/").with(httpBasic("disableduser", "secret123")))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Authentic form login with CSRF token succeeds and redirects to root landing page")
    void formLoginWithCsrf_authenticatesSuccessfully_redirects() throws Exception {
        this.mockMvc.perform(post("/login")
                        .param("username", "dbuser")
                        .param("password", "secret123")
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"));
    }

}
