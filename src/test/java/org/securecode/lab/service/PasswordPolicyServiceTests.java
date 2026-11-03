/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.securecode.lab.exception.PasswordPolicyException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Unit tests for PasswordPolicyService.
 *
 * Validates byte-length calculations, boundary acceptance (71, 72 bytes),
 * rejection of oversized passwords (73, 80 bytes), confirmation/username checks,
 * and ensures oversized passwords are never delegated to PasswordEncoder.
 */
@ExtendWith(MockitoExtension.class)
class PasswordPolicyServiceTests {

    @Mock
    private PasswordEncoder passwordEncoder;

    private PasswordPolicyService passwordPolicyService;

    private final String p71 = "P@ssw0rd_Boundary_71Bytes_OK!" + "ü".repeat(21);
    private final String p72 = "P@ssw0rd_Boundary_72Bytes_OK" + "ü".repeat(22);
    private final String p73 = "P@ssw0rd_Boundary_73Bytes_X" + "ü".repeat(23);
    private final String p80 = "P@ssw0rd_80Bytes_OK!" + "ü".repeat(30);

    @BeforeEach
    void setUp() {
        passwordPolicyService = new PasswordPolicyService(passwordEncoder);
    }

    @Nested
    @DisplayName("1. UTF-8 Byte Length Boundary Validation")
    class ByteLengthBoundaryTests {

        @Test
        @DisplayName("Null password throws PasswordPolicyException")
        void nullPassword_throwsException() {
            assertThatThrownBy(() -> passwordPolicyService.validateByteLength(null))
                    .isInstanceOf(PasswordPolicyException.class)
                    .hasMessage("Password cannot be null.");
        }

        @Test
        @DisplayName("Password of 71 UTF-8 bytes passes validation")
        void password71Bytes_passesValidation() {
            assertThat(p71.getBytes(StandardCharsets.UTF_8).length).isEqualTo(71);
            passwordPolicyService.validateByteLength(p71);
        }

        @Test
        @DisplayName("Password of 72 UTF-8 bytes passes validation")
        void password72Bytes_passesValidation() {
            assertThat(p72.getBytes(StandardCharsets.UTF_8).length).isEqualTo(72);
            passwordPolicyService.validateByteLength(p72);
        }

        @Test
        @DisplayName("Password of 73 UTF-8 bytes throws PasswordPolicyException with byte details")
        void password73Bytes_throwsException() {
            assertThat(p73.getBytes(StandardCharsets.UTF_8).length).isEqualTo(73);
            assertThatThrownBy(() -> passwordPolicyService.validateByteLength(p73))
                    .isInstanceOf(PasswordPolicyException.class)
                    .hasMessageContaining("72 UTF-8 bytes")
                    .hasMessageContaining("73 bytes");
        }

        @Test
        @DisplayName("Password of 80 UTF-8 bytes throws PasswordPolicyException with byte details")
        void password80Bytes_throwsException() {
            assertThat(p80.getBytes(StandardCharsets.UTF_8).length).isEqualTo(80);
            assertThatThrownBy(() -> passwordPolicyService.validateByteLength(p80))
                    .isInstanceOf(PasswordPolicyException.class)
                    .hasMessageContaining("72 UTF-8 bytes")
                    .hasMessageContaining("80 bytes");
        }
    }

    @Nested
    @DisplayName("2. Registration Policy Validation")
    class RegistrationPolicyTests {

        @Test
        @DisplayName("Matching password and confirmation not equal to username passes validation")
        void validRegistration_passes() {
            passwordPolicyService.validateRegistrationPolicy("valid_user", p72, p72);
        }

        @Test
        @DisplayName("Mismatched password and confirmation throws PasswordPolicyException")
        void mismatchedConfirmation_throwsException() {
            assertThatThrownBy(() -> passwordPolicyService.validateRegistrationPolicy("valid_user", p72, "Mismatch123!"))
                    .isInstanceOf(PasswordPolicyException.class)
                    .hasMessage("Passwords do not match.");
        }

        @Test
        @DisplayName("Password identical to username throws PasswordPolicyException")
        void passwordEqualsUsername_throwsException() {
            String userPass = "SameUserPass1!";
            assertThatThrownBy(() -> passwordPolicyService.validateRegistrationPolicy(userPass, userPass, userPass))
                    .isInstanceOf(PasswordPolicyException.class)
                    .hasMessage("Password cannot be identical to the username.");
        }
    }

    @Nested
    @DisplayName("3. Encoding & Delegation Protections")
    class EncodingDelegationTests {

        @Test
        @DisplayName("Valid 72-byte password delegates to PasswordEncoder")
        void validPassword_encodesSuccessfully() {
            when(passwordEncoder.encode(p72)).thenReturn("{bcrypt}$2a$10$hashedValue");

            String hash = passwordPolicyService.encode(p72);

            assertThat(hash).isEqualTo("{bcrypt}$2a$10$hashedValue");
            verify(passwordEncoder).encode(p72);
        }

        @Test
        @DisplayName("Oversized 73-byte password is rejected and NEVER passed to PasswordEncoder")
        void oversized73Bytes_isNeverEncoded() {
            assertThatThrownBy(() -> passwordPolicyService.encode(p73))
                    .isInstanceOf(PasswordPolicyException.class);

            verify(passwordEncoder, never()).encode(anyString());
        }

        @Test
        @DisplayName("Oversized 80-byte password is rejected and NEVER passed to PasswordEncoder")
        void oversized80Bytes_isNeverEncoded() {
            assertThatThrownBy(() -> passwordPolicyService.encode(p80))
                    .isInstanceOf(PasswordPolicyException.class);

            verify(passwordEncoder, never()).encode(anyString());
        }

        @Test
        @DisplayName("matches() delegates directly to PasswordEncoder")
        void matches_delegatesToEncoder() {
            when(passwordEncoder.matches("rawPass", "encodedHash")).thenReturn(true);

            boolean result = passwordPolicyService.matches("rawPass", "encodedHash");

            assertThat(result).isTrue();
            verify(passwordEncoder).matches("rawPass", "encodedHash");
        }
    }
}
