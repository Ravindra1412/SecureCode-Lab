/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.repository;

import org.securecode.lab.entity.UserEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

/**
 * Spring Data JPA repository for managing persistent UserEntity records.
 */
@Repository
public interface UserRepository extends JpaRepository<UserEntity, Long> {

    /**
     * Finds a user by their unique username.
     *
     * @param username the username to look up
     * @return an Optional containing the UserEntity if found, or empty if not
     */
    Optional<UserEntity> findByUsername(String username);

}
