/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 SecureCode Lab Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.securecode.lab;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Entry point for the SecureCode Lab security testing platform.
 */
@SpringBootApplication
public class SecureCodeLabApplication {

    public static void main(String[] args) {
        SpringApplication.run(SecureCodeLabApplication.class, args);
    }

}
