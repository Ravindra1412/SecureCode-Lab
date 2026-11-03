/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.repository;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.securecode.lab.entity.UserEntity;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.AutoConfigureTestDatabase;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.dao.DataIntegrityViolationException;

import java.time.OffsetDateTime;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Data layer tests for UserRepository verifying CRUD, constraints, and audit timestamps.
 * Uses Replace.NONE to retain the configured profile DataSource (H2 in test, PostgreSQL in postgres-test).
 */
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
class UserRepositoryTests {

    @Autowired
    private UserRepository userRepository;

    @Test
    @DisplayName("Successfully save and retrieve user by username")
    void saveAndFindUser_success() {
        UserEntity user = new UserEntity("alice", "{bcrypt}$2a$10$dummyHash", "ROLE_USER", true);
        UserEntity saved = userRepository.saveAndFlush(user);

        assertThat(saved.getId()).isNotNull();

        Optional<UserEntity> retrieved = userRepository.findByUsername("alice");
        assertThat(retrieved).isPresent();
        assertThat(retrieved.get().getUsername()).isEqualTo("alice");
        assertThat(retrieved.get().getRole()).isEqualTo("ROLE_USER");
        assertThat(retrieved.get().isEnabled()).isTrue();
    }

    @Test
    @DisplayName("Searching for nonexistent username returns empty Optional")
    void findByUsername_notFound() {
        Optional<UserEntity> result = userRepository.findByUsername("nonexistent");
        assertThat(result).isEmpty();
    }

    @Test
    @DisplayName("Duplicate username violates unique constraint and throws DataIntegrityViolationException")
    void uniqueUsernameConstraint_enforced() {
        UserEntity user1 = new UserEntity("bob", "{bcrypt}$2a$10$dummy1", "ROLE_USER", true);
        userRepository.saveAndFlush(user1);

        UserEntity user2 = new UserEntity("bob", "{bcrypt}$2a$10$dummy2", "ROLE_ADMIN", true);
        assertThatThrownBy(() -> userRepository.saveAndFlush(user2))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    @DisplayName("Audit timestamps are automatically populated on insert and updatedAt is updated on modification")
    void auditTimestamps_populatedAndPreserved() {
        UserEntity user = new UserEntity("charlie", "{bcrypt}$2a$10$dummy", "ROLE_USER", true);
        UserEntity created = userRepository.saveAndFlush(user);

        OffsetDateTime initialCreatedAt = created.getCreatedAt();
        OffsetDateTime initialUpdatedAt = created.getUpdatedAt();

        assertThat(initialCreatedAt).isNotNull();
        assertThat(initialUpdatedAt).isNotNull();

        // Update a field and flush changes
        created.setRole("ROLE_ADMIN");
        UserEntity updated = userRepository.saveAndFlush(created);

        assertThat(updated.getCreatedAt()).isEqualTo(initialCreatedAt);
        assertThat(updated.getUpdatedAt()).isAfterOrEqualTo(initialUpdatedAt);
    }

}
