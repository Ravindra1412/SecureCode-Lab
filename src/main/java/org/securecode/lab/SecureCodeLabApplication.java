/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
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
