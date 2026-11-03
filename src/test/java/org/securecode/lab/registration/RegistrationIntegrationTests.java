/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.registration;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.securecode.lab.dto.RegistrationForm;
import org.securecode.lab.entity.UserEntity;
import org.securecode.lab.exception.PasswordPolicyException;
import org.securecode.lab.ratelimit.RateLimiterService;
import org.securecode.lab.repository.UserRepository;
import org.securecode.lab.service.PasswordPolicyService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.validation.BindingResult;
import org.springframework.validation.FieldError;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.model;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

/**
 * Integration tests for the Secure User Registration flow.
 *
 * Verifies form accessibility, input validation, BCrypt password hashing, UTF-8 byte
 * limit enforcement, server-assigned roles, duplicate username handling, and CSRF protection.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class RegistrationIntegrationTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private PasswordPolicyService passwordPolicyService;

    @Autowired(required = false)
    private RateLimiterService rateLimiterService;

    @BeforeEach
    void setUp() {
        if (rateLimiterService != null) {
            rateLimiterService.reset();
        }
    }

    @Test
    @DisplayName("Unauthenticated client can access GET /register form")
    void getRegistrationForm_unauthenticated_returns200() throws Exception {
        this.mockMvc.perform(get("/register"))
                .andExpect(status().isOk())
                .andExpect(view().name("register"))
                .andExpect(model().attributeExists("registrationForm"));
    }

    @Test
    @DisplayName("Unauthenticated client can access GET /login default login page")
    void getLoginPage_unauthenticated_returns200() throws Exception {
        this.mockMvc.perform(get("/login"))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("Valid registration succeeds, sets server-assigned role/enabled, hashes password, and enables login")
    void successfulRegistration_createsUser_andEnablesAuthentication() throws Exception {
        String username = "validuser";
        String rawPassword = "ValidPassword123";

        // 1. Submit registration form with CSRF token
        this.mockMvc.perform(post("/register")
                        .param("username", username)
                        .param("password", rawPassword)
                        .param("confirmPassword", rawPassword)
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login"));

        // 2. Verify database entity persistence and server-assigned values
        Optional<UserEntity> savedOptional = userRepository.findByUsername(username);
        assertThat(savedOptional).isPresent();
        UserEntity saved = savedOptional.get();

        assertThat(saved.getUsername()).isEqualTo(username);
        assertThat(saved.getRole()).isEqualTo("ROLE_USER");
        assertThat(saved.isEnabled()).isTrue();
        assertThat(saved.getPassword()).startsWith("{bcrypt}");
        assertThat(passwordEncoder.matches(rawPassword, saved.getPassword())).isTrue();

        // 3. Verify HTTP Basic login with newly registered credentials
        this.mockMvc.perform(get("/").with(httpBasic(username, rawPassword)))
                .andExpect(status().isOk());

        // 4. Verify Form Login with newly registered credentials and CSRF
        this.mockMvc.perform(post("/login")
                        .param("username", username)
                        .param("password", rawPassword)
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"));
    }

    @Test
    @DisplayName("Unicode password within 72 UTF-8 bytes registers and authenticates successfully")
    void unicodePassword_within72Bytes_registersSuccessfully() throws Exception {
        String username = "unicodetest";
        String unicodePassword = "P@sswörd_123_ü"; // Accented characters within 72 bytes

        this.mockMvc.perform(post("/register")
                        .param("username", username)
                        .param("password", unicodePassword)
                        .param("confirmPassword", unicodePassword)
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/login"));

        Optional<UserEntity> user = userRepository.findByUsername(username);
        assertThat(user).isPresent();
        assertThat(passwordEncoder.matches(unicodePassword, user.get().getPassword())).isTrue();
    }

    @Test
    @DisplayName("Unicode password exceeding 72 UTF-8 bytes is rejected to prevent BCrypt truncation")
    void unicodePassword_exceeding72Bytes_rejectedByPolicy() throws Exception {
        String username = "emojioverflow";
        // 20 emojis: each emoji is 4 UTF-8 bytes = 80 bytes (exceeds 72 bytes, though char length is 20)
        String emojiPassword = "\uD83D\uDE00".repeat(20);

        this.mockMvc.perform(post("/register")
                        .param("username", username)
                        .param("password", emojiPassword)
                        .param("confirmPassword", emojiPassword)
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(view().name("register"))
                .andExpect(model().attributeHasFieldErrors("registrationForm", "password"));

        assertThat(userRepository.findByUsername(username)).isEmpty();
    }

    @Test
    @DisplayName("Duplicate username registration is rejected with friendly error without SQL exception")
    void duplicateUsername_rejectedWithFriendlyError() throws Exception {
        // Pre-seed user
        userRepository.save(new UserEntity("duplicateuser", passwordEncoder.encode("Secret123"), "ROLE_USER", true));

        this.mockMvc.perform(post("/register")
                        .param("username", "duplicateuser")
                        .param("password", "DifferentPass123")
                        .param("confirmPassword", "DifferentPass123")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(view().name("register"))
                .andExpect(model().attributeHasFieldErrors("registrationForm", "username"));
    }

    @Test
    @DisplayName("Password confirmation mismatch is rejected without database persistence")
    void passwordConfirmationMismatch_rejected() throws Exception {
        this.mockMvc.perform(post("/register")
                        .param("username", "mismatchuser")
                        .param("password", "Password123")
                        .param("confirmPassword", "Mismatch123")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(view().name("register"))
                .andExpect(model().attributeHasFieldErrors("registrationForm", "confirmPassword"));

        assertThat(userRepository.findByUsername("mismatchuser")).isEmpty();
    }

    @Test
    @DisplayName("Password identical to username is rejected by policy")
    void passwordMatchingUsername_rejected() throws Exception {
        this.mockMvc.perform(post("/register")
                        .param("username", "sameidentity")
                        .param("password", "sameidentity")
                        .param("confirmPassword", "sameidentity")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(view().name("register"))
                .andExpect(model().attributeHasFieldErrors("registrationForm", "password"));

        assertThat(userRepository.findByUsername("sameidentity")).isEmpty();
    }

    @Test
    @DisplayName("Password shorter than 8 characters is rejected by Bean Validation")
    void shortPassword_rejectedByValidation() throws Exception {
        this.mockMvc.perform(post("/register")
                        .param("username", "shortpassuser")
                        .param("password", "short")
                        .param("confirmPassword", "short")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(view().name("register"))
                .andExpect(model().attributeHasFieldErrors("registrationForm", "password"));
    }

    @Test
    @DisplayName("Password longer than 64 characters is rejected by Bean Validation")
    void longPassword_rejectedByValidation() throws Exception {
        String longPassword = "A".repeat(65);

        this.mockMvc.perform(post("/register")
                        .param("username", "longpassuser")
                        .param("password", longPassword)
                        .param("confirmPassword", longPassword)
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(view().name("register"))
                .andExpect(model().attributeHasFieldErrors("registrationForm", "password"));
    }

    @Test
    @DisplayName("Username with invalid characters is rejected by Bean Validation")
    void invalidUsername_rejectedByValidation() throws Exception {
        this.mockMvc.perform(post("/register")
                        .param("username", "user<script>alert(1)</script>")
                        .param("password", "ValidPass123")
                        .param("confirmPassword", "ValidPass123")
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(view().name("register"))
                .andExpect(model().attributeHasFieldErrors("registrationForm", "username"));
    }

    @Test
    @DisplayName("Submitting registration without CSRF token returns 403 Forbidden")
    void missingCsrf_returns403Forbidden() throws Exception {
        this.mockMvc.perform(post("/register")
                        .param("username", "csrfuser")
                        .param("password", "ValidPass123")
                        .param("confirmPassword", "ValidPass123"))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("Bean validation failure (short password) does not redisplay password in HTML, and clears DTO and BindingResult")
    void shortPasswordValidationFailure_doesNotRedisplayPassword_andClearsModelAndBindingResult() throws Exception {
        String username = "charlie";
        String shortPassword = "tiny";

        MvcResult result = this.mockMvc.perform(post("/register")
                        .param("username", username)
                        .param("password", shortPassword)
                        .param("confirmPassword", shortPassword)
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(view().name("register"))
                .andExpect(model().attributeHasFieldErrors("registrationForm", "password"))
                .andExpect(content().string(not(containsString(shortPassword))))
                .andExpect(content().string(containsString("value=\"" + username + "\"")))
                .andExpect(content().string(containsString("Password must be between 8 and 64 characters")))
                .andReturn();

        RegistrationForm formInModel = (RegistrationForm) result.getModelAndView().getModel().get("registrationForm");
        assertThat(formInModel.getPassword()).isNull();
        assertThat(formInModel.getConfirmPassword()).isNull();
        assertThat(formInModel.getUsername()).isEqualTo(username);

        BindingResult bindingResult = (BindingResult) result.getModelAndView().getModel()
                .get(BindingResult.MODEL_KEY_PREFIX + "registrationForm");
        FieldError passwordError = bindingResult.getFieldError("password");
        assertThat(passwordError).isNotNull();
        assertThat(passwordError.getRejectedValue()).isNull();
        assertThat(bindingResult.getFieldValue("password")).isNull();
    }

    @Test
    @DisplayName("Password confirmation mismatch does not redisplay password or confirmation in HTML, and clears DTO and BindingResult")
    void passwordMismatchFailure_doesNotRedisplayPasswords_andClearsModelAndBindingResult() throws Exception {
        String username = "mismatch_user";
        String rawPassword = "SecretPassword123!";
        String mismatchPassword = "MismatchPassword456!";

        MvcResult result = this.mockMvc.perform(post("/register")
                        .param("username", username)
                        .param("password", rawPassword)
                        .param("confirmPassword", mismatchPassword)
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(view().name("register"))
                .andExpect(model().attributeHasFieldErrors("registrationForm", "confirmPassword"))
                .andExpect(content().string(not(containsString(rawPassword))))
                .andExpect(content().string(not(containsString(mismatchPassword))))
                .andExpect(content().string(containsString("value=\"" + username + "\"")))
                .andExpect(content().string(containsString("Passwords do not match.")))
                .andReturn();

        RegistrationForm formInModel = (RegistrationForm) result.getModelAndView().getModel().get("registrationForm");
        assertThat(formInModel.getPassword()).isNull();
        assertThat(formInModel.getConfirmPassword()).isNull();
        assertThat(formInModel.getUsername()).isEqualTo(username);

        BindingResult bindingResult = (BindingResult) result.getModelAndView().getModel()
                .get(BindingResult.MODEL_KEY_PREFIX + "registrationForm");
        FieldError confirmError = bindingResult.getFieldError("confirmPassword");
        assertThat(confirmError).isNotNull();
        assertThat(confirmError.getRejectedValue()).isNull();
        assertThat(bindingResult.getFieldValue("confirmPassword")).isNull();
    }

    @Test
    @DisplayName("Duplicate username rejection does not redisplay submitted password in HTML, and preserves error message and username")
    void duplicateUsernameFailure_doesNotRedisplayPassword_andClearsModel() throws Exception {
        String existingUser = "existing_user";
        String rawPassword = "SecretPassword123!";

        userRepository.save(new UserEntity(existingUser, passwordEncoder.encode(rawPassword), "ROLE_USER", true));

        MvcResult result = this.mockMvc.perform(post("/register")
                        .param("username", existingUser)
                        .param("password", rawPassword)
                        .param("confirmPassword", rawPassword)
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(view().name("register"))
                .andExpect(model().attributeHasFieldErrors("registrationForm", "username"))
                .andExpect(content().string(not(containsString(rawPassword))))
                .andExpect(content().string(containsString("value=\"" + existingUser + "\"")))
                .andExpect(content().string(containsString("Username is already taken.")))
                .andReturn();

        RegistrationForm formInModel = (RegistrationForm) result.getModelAndView().getModel().get("registrationForm");
        assertThat(formInModel.getPassword()).isNull();
        assertThat(formInModel.getConfirmPassword()).isNull();
        assertThat(formInModel.getUsername()).isEqualTo(existingUser);
    }

    @Nested
    @DisplayName("Password UTF-8 Byte Boundary Policy Tests (71, 72, 73, 80 Bytes)")
    class PasswordByteBoundaryTests {

        private final String p71 = "P@ssw0rd_Boundary_71Bytes_OK!" + "ü".repeat(21);
        private final String p72 = "P@ssw0rd_Boundary_72Bytes_OK" + "ü".repeat(22);
        private final String p73 = "P@ssw0rd_Boundary_73Bytes_X" + "ü".repeat(23);
        private final String p80 = "P@ssw0rd_80Bytes_OK!" + "ü".repeat(30);

        @Test
        @DisplayName("1. Password of exactly 71 UTF-8 bytes is accepted by policy and encodes successfully")
        void password_exactly71Bytes_acceptedByPolicy() throws Exception {
            assertThat(p71.getBytes(StandardCharsets.UTF_8).length).isEqualTo(71);
            assertThat(p71.length()).isBetween(8, 64);

            String username = "boundary_user_71";
            mockMvc.perform(post("/register")
                            .param("username", username)
                            .param("password", p71)
                            .param("confirmPassword", p71)
                            .with(csrf()))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login"));

            Optional<UserEntity> userOpt = userRepository.findByUsername(username);
            assertThat(userOpt).isPresent();
            UserEntity user = userOpt.get();
            assertThat(user.getPassword()).startsWith("{bcrypt}$2a$10$");
            assertThat(passwordEncoder.matches(p71, user.getPassword())).isTrue();

            // Verify authentication succeeds with the registered 71-byte password
            mockMvc.perform(get("/").with(httpBasic(username, p71)))
                    .andExpect(status().isOk());
        }

        @Test
        @DisplayName("2. Password of exactly 72 UTF-8 bytes is accepted by policy and encodes successfully")
        void password_exactly72Bytes_acceptedByPolicy() throws Exception {
            assertThat(p72.getBytes(StandardCharsets.UTF_8).length).isEqualTo(72);
            assertThat(p72.length()).isBetween(8, 64);

            String username = "boundary_user_72";
            mockMvc.perform(post("/register")
                            .param("username", username)
                            .param("password", p72)
                            .param("confirmPassword", p72)
                            .with(csrf()))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/login"));

            Optional<UserEntity> userOpt = userRepository.findByUsername(username);
            assertThat(userOpt).isPresent();
            UserEntity user = userOpt.get();
            assertThat(user.getPassword()).startsWith("{bcrypt}$2a$10$");
            assertThat(passwordEncoder.matches(p72, user.getPassword())).isTrue();

            // Verify authentication succeeds with the registered 72-byte password
            mockMvc.perform(get("/").with(httpBasic(username, p72)))
                    .andExpect(status().isOk());
        }

        @Test
        @DisplayName("3. Password of exactly 73 UTF-8 bytes is rejected, not encoded, not persisted, and form fields cleared")
        void password_exactly73Bytes_rejectedByPolicy() throws Exception {
            assertThat(p73.getBytes(StandardCharsets.UTF_8).length).isEqualTo(73);
            assertThat(p73.length()).isBetween(8, 64);

            // Verify reusable policy service directly rejects before encoding
            assertThatThrownBy(() -> passwordPolicyService.validateByteLength(p73))
                    .isInstanceOf(PasswordPolicyException.class)
                    .hasMessageContaining("72 UTF-8 bytes")
                    .hasMessageContaining("73 bytes");

            assertThatThrownBy(() -> passwordPolicyService.encode(p73))
                    .isInstanceOf(PasswordPolicyException.class);

            String username = "boundary_user_73";
            MvcResult mvcResult = mockMvc.perform(post("/register")
                            .param("username", username)
                            .param("password", p73)
                            .param("confirmPassword", p73)
                            .with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(view().name("register"))
                    .andExpect(model().attributeHasFieldErrors("registrationForm", "password"))
                    .andReturn();

            // Verify oversized password is NOT persisted
            assertThat(userRepository.findByUsername(username)).isEmpty();

            // Verify form fields are cleared and password is not redisplayed
            RegistrationForm returnedForm = (RegistrationForm) mvcResult.getModelAndView().getModel().get("registrationForm");
            assertThat(returnedForm.getPassword()).isNull();
            assertThat(returnedForm.getConfirmPassword()).isNull();

            String responseHtml = mvcResult.getResponse().getContentAsString();
            assertThat(responseHtml).doesNotContain(p73);
        }

        @Test
        @DisplayName("4. Password of exactly 80 UTF-8 bytes is rejected, not encoded, not persisted, and form fields cleared")
        void password_exactly80Bytes_rejectedByPolicy() throws Exception {
            assertThat(p80.getBytes(StandardCharsets.UTF_8).length).isEqualTo(80);
            assertThat(p80.length()).isBetween(8, 64);

            // Verify reusable policy service directly rejects before encoding
            assertThatThrownBy(() -> passwordPolicyService.validateByteLength(p80))
                    .isInstanceOf(PasswordPolicyException.class)
                    .hasMessageContaining("72 UTF-8 bytes")
                    .hasMessageContaining("80 bytes");

            assertThatThrownBy(() -> passwordPolicyService.encode(p80))
                    .isInstanceOf(PasswordPolicyException.class);

            String username = "boundary_user_80";
            MvcResult mvcResult = mockMvc.perform(post("/register")
                            .param("username", username)
                            .param("password", p80)
                            .param("confirmPassword", p80)
                            .with(csrf()))
                    .andExpect(status().isOk())
                    .andExpect(view().name("register"))
                    .andExpect(model().attributeHasFieldErrors("registrationForm", "password"))
                    .andReturn();

            // Verify oversized password is NOT persisted
            assertThat(userRepository.findByUsername(username)).isEmpty();

            // Verify form fields are cleared and password is not redisplayed
            RegistrationForm returnedForm = (RegistrationForm) mvcResult.getModelAndView().getModel().get("registrationForm");
            assertThat(returnedForm.getPassword()).isNull();
            assertThat(returnedForm.getConfirmPassword()).isNull();

            String responseHtml = mvcResult.getResponse().getContentAsString();
            assertThat(responseHtml).doesNotContain(p80);
        }
    }

}
