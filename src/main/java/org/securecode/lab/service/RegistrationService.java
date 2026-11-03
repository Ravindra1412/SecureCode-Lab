/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.service;

import org.securecode.lab.dto.RegistrationForm;
import org.securecode.lab.entity.UserEntity;
import org.securecode.lab.exception.DuplicateUsernameException;
import org.securecode.lab.exception.PasswordPolicyException;
import org.securecode.lab.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Service managing user registration business logic.
 *
 * Enforces UTF-8 byte limits prior to BCrypt hashing, sets server-assigned
 * privileges (ROLE_USER, enabled=true), and precisely catches unique constraint
 * violations without masking unrelated database failures.
 */
@Service
public class RegistrationService {

    private static final Logger log = LoggerFactory.getLogger(RegistrationService.class);

    private final UserRepository userRepository;
    private final PasswordPolicyService passwordPolicyService;

    public RegistrationService(UserRepository userRepository, PasswordPolicyService passwordPolicyService) {
        this.userRepository = userRepository;
        this.passwordPolicyService = passwordPolicyService;
    }

    @Transactional
    public UserEntity registerUser(RegistrationForm form) {
        String username = form.getUsername().trim();
        String password = form.getPassword();
        String confirmPassword = form.getConfirmPassword();

        // 1. Enforce password policy (confirmation match, username disparity, 72-byte limit)
        passwordPolicyService.validateRegistrationPolicy(username, password, confirmPassword);

        // 2. Defensive pre-check for existing username
        if (userRepository.findByUsername(username).isPresent()) {
            throw new DuplicateUsernameException("Username is already taken.");
        }

        // 3. Server-assigned privileges and account status (Mass Assignment immunity)
        UserEntity newUser = new UserEntity();
        newUser.setUsername(username);
        newUser.setPassword(passwordPolicyService.encode(password));
        newUser.setRole("ROLE_USER");
        newUser.setEnabled(true);

        // 6. Persistence with specific constraint violation handling
        try {
            return userRepository.save(newUser);
        } catch (DataIntegrityViolationException ex) {
            if (isDuplicateUsernameViolation(ex)) {
                log.warn("Concurrent duplicate username registration detected for: {}", username);
                throw new DuplicateUsernameException("Username is already taken.");
            }
            // Do NOT mask unrelated database failures
            throw ex;
        }
    }

    /**
     * Determines if a DataIntegrityViolationException is specifically caused by the
     * username unique constraint (uk_app_users_username).
     */
    private boolean isDuplicateUsernameViolation(DataIntegrityViolationException ex) {
        Throwable root = ex.getRootCause() != null ? ex.getRootCause() : ex;
        String message = root.getMessage();
        if (message != null) {
            String lower = message.toLowerCase();
            return lower.contains("uk_app_users_username")
                    || lower.contains("app_users(username")
                    || lower.contains("23505");
        }
        return false;
    }

}
