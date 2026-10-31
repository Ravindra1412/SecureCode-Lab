/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 SecureCode Lab Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.securecode.lab.exception;

/**
 * Domain exception thrown when a password violates security policy rules
 * (e.g. exceeding 72 UTF-8 bytes to prevent BCrypt truncation, or matching username).
 */
public class PasswordPolicyException extends RuntimeException {

    public PasswordPolicyException(String message) {
        super(message);
    }

}
