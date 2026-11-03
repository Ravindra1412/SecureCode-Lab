/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.exception;

/**
 * Domain exception thrown when registration is attempted with an already-registered username.
 * Prevents leaking low-level DataIntegrityViolationException or SQL schema details.
 */
public class DuplicateUsernameException extends RuntimeException {

    public DuplicateUsernameException(String message) {
        super(message);
    }

}
