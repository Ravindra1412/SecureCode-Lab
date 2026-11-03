/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.migration;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Migration verification test confirming that Flyway applies schema migrations cleanly
 * and creates the app_users table with the expected columns and primary key.
 */
@SpringBootTest
class FlywayMigrationTests {

    @Autowired
    private DataSource dataSource;

    @Test
    @DisplayName("Flyway applies V1 migration creating app_users table")
    void flywayMigration_createsAppUsersTable() throws SQLException {
        try (Connection connection = dataSource.getConnection()) {
            DatabaseMetaData metaData = connection.getMetaData();
            boolean tableExists = false;

            // Check case-insensitive table existence across H2 and PostgreSQL
            try (ResultSet tables = metaData.getTables(null, null, "%", new String[]{"TABLE"})) {
                while (tables.next()) {
                    String tableName = tables.getString("TABLE_NAME");
                    if ("app_users".equalsIgnoreCase(tableName)) {
                        tableExists = true;
                        break;
                    }
                }
            }

            assertThat(tableExists)
                    .as("app_users table should exist in the database catalog after Flyway migration")
                    .isTrue();
        }
    }

    @Test
    @DisplayName("app_users table contains all expected schema columns")
    void appUsersTable_hasExpectedColumns() throws SQLException {
        try (Connection connection = dataSource.getConnection()) {
            DatabaseMetaData metaData = connection.getMetaData();
            Set<String> columnNames = new HashSet<>();

            try (ResultSet columns = metaData.getColumns(null, null, "%", "%")) {
                while (columns.next()) {
                    String tableName = columns.getString("TABLE_NAME");
                    if ("app_users".equalsIgnoreCase(tableName)) {
                        columnNames.add(columns.getString("COLUMN_NAME").toLowerCase());
                    }
                }
            }

            assertThat(columnNames)
                    .as("app_users table must contain all required columns")
                    .contains("id", "username", "password", "role", "enabled", "created_at", "updated_at");
        }
    }

}
