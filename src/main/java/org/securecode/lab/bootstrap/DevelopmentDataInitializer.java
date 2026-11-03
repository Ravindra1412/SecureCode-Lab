/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.bootstrap;

import org.securecode.lab.entity.UserEntity;
import org.securecode.lab.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Bootstrap runner active ONLY in the 'dev' profile.
 *
 * Automatically seeds an initial development user ("user" / "password") if not already present.
 * Disabled completely in 'test', 'postgres-test', and 'prod' profiles to prevent test pollution
 * or development credentials leaking into production.
 */
@Component
@Profile("dev")
public class DevelopmentDataInitializer implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(DevelopmentDataInitializer.class);

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public DevelopmentDataInitializer(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public void run(String... args) {
        if (userRepository.findByUsername("user").isEmpty()) {
            log.info("Seeding initial development user 'user' into database...");
            UserEntity devUser = new UserEntity(
                    "user",
                    passwordEncoder.encode("password"),
                    "ROLE_USER",
                    true
            );
            userRepository.save(devUser);
            log.info("Development user successfully seeded.");
        } else {
            log.info("Development user 'user' already exists in database; skipping initialization.");
        }
    }

}
