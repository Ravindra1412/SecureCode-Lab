/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.service;

import org.securecode.lab.exception.PasswordPolicyException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;

/**
 * Reusable service enforcing password security policies and safe BCrypt encoding.
 *
 * Centralizes password policy enforcement to ensure future password-change,
 * reset, or administrative update workflows cannot bypass security boundaries:
 * 1. Validates that passwords do not exceed BCrypt's 72 UTF-8 byte boundary (CWE-20).
 * 2. Enforces password confirmation matching and username disparity rules.
 * 3. Enforces UTF-8 byte limits prior to encoding through DelegatingPasswordEncoder.
 */
@Service
public class PasswordPolicyService {

    public static final int MAX_BCRYPT_BYTES = 72;

    private final PasswordEncoder passwordEncoder;

    public PasswordPolicyService(PasswordEncoder passwordEncoder) {
        this.passwordEncoder = passwordEncoder;
    }

    /**
     * Validates that the raw password complies with the maximum UTF-8 byte boundary (72 bytes).
     *
     * @param password raw password input
     * @throws PasswordPolicyException if password is null or exceeds 72 UTF-8 bytes
     */
    public void validateByteLength(String password) {
        if (password == null) {
            throw new PasswordPolicyException("Password cannot be null.");
        }
        byte[] passwordBytes = password.getBytes(StandardCharsets.UTF_8);
        if (passwordBytes.length > MAX_BCRYPT_BYTES) {
            throw new PasswordPolicyException(
                    "Password exceeds maximum allowed size of 72 UTF-8 bytes (current size: " + passwordBytes.length + " bytes)."
            );
        }
    }

    /**
     * Validates user registration password policy rules:
     * 1. Confirmation password must match.
     * 2. Password cannot be identical to username.
     * 3. Password cannot exceed 72 UTF-8 bytes.
     *
     * @param username client username
     * @param password client password
     * @param confirmPassword client confirmation password
     * @throws PasswordPolicyException if any validation rule is violated
     */
    public void validateRegistrationPolicy(String username, String password, String confirmPassword) {
        if (!password.equals(confirmPassword)) {
            throw new PasswordPolicyException("Passwords do not match.");
        }
        if (password.equalsIgnoreCase(username)) {
            throw new PasswordPolicyException("Password cannot be identical to the username.");
        }
        validateByteLength(password);
    }

    /**
     * Safely encodes a password using the configured PasswordEncoder after validating
     * that its UTF-8 byte length does not exceed BCrypt's 72-byte limit.
     *
     * @param rawPassword plain-text password
     * @return encoded password hash
     * @throws PasswordPolicyException if password exceeds 72 UTF-8 bytes
     */
    public String encode(String rawPassword) {
        validateByteLength(rawPassword);
        return passwordEncoder.encode(rawPassword);
    }

    /**
     * Verifies whether a raw password matches an encoded password hash.
     *
     * @param rawPassword plain-text password
     * @param encodedPassword encoded password hash
     * @return true if credentials match
     */
    public boolean matches(String rawPassword, String encodedPassword) {
        return passwordEncoder.matches(rawPassword, encodedPassword);
    }

}
