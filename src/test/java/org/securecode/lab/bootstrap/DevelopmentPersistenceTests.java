/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.bootstrap;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.securecode.lab.SecureCodeLabApplication;
import org.securecode.lab.repository.UserRepository;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.env.PropertiesPropertySourceLoader;
import org.springframework.boot.web.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.PropertySource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.mock.env.MockEnvironment;

import java.io.IOException;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies development-profile persistent H2 database configuration and confirms
 * that registered users survive an application shutdown and restart without
 * duplicating the development seed account.
 */
class DevelopmentPersistenceTests {

    private static final Pattern CSRF_PATTERN = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"");

    @Test
    @DisplayName("1. Development profile configures persistent file-based H2 storage under ./data/securecode_dev")
    void devProfile_configuresFileBasedPersistentH2() throws Exception {
        PropertiesPropertySourceLoader loader = new PropertiesPropertySourceLoader();
        List<PropertySource<?>> devSources = loader.load("dev", new ClassPathResource("application-dev.properties"));
        assertThat(devSources).isNotEmpty();

        MockEnvironment devEnv = new MockEnvironment();
        devSources.forEach(devEnv.getPropertySources()::addLast);

        String url = devEnv.getProperty("spring.datasource.url");
        assertThat(url)
                .isNotNull()
                .startsWith("jdbc:h2:file:./data/securecode_dev;")
                .contains("MODE=PostgreSQL")
                .contains("DATABASE_TO_LOWER=TRUE")
                .doesNotContain("jdbc:h2:mem:");
        assertThat(devEnv.getProperty("spring.jpa.hibernate.ddl-auto")).isEqualTo("validate");
        assertThat(devEnv.getProperty("spring.flyway.enabled")).isEqualTo("true");
    }

    @Test
    @DisplayName("2. Registered user can log in after full dev-profile shutdown and restart without duplicate seed users")
    void registeredUser_persistsAcrossApplicationRestart(@TempDir Path tempDir) throws Exception {
        Path dbBasePath = tempDir.resolve("securecode_dev");
        String jdbcUrl = "jdbc:h2:file:" + dbBasePath.toAbsolutePath().toString().replace("\\", "/")
                + ";MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH";

        String registeredUsername = "student2";
        String registeredPassword = "StudentPass_2026!";

        // Startup #1: Register student2 and verify initial login
        try (ConfigurableApplicationContext ctx1 = startDevContext(jdbcUrl)) {
            int port1 = ((ServletWebServerApplicationContext) ctx1).getWebServer().getPort();
            HttpClient client1 = newCookieClient();

            registerUser(client1, port1, registeredUsername, registeredPassword);
            loginAndVerifyDashboard(client1, port1, registeredUsername, registeredPassword);

            UserRepository repo1 = ctx1.getBean(UserRepository.class);
            assertThat(repo1.findByUsername("user")).isPresent();
            assertThat(repo1.findByUsername(registeredUsername)).isPresent();
            assertThat(repo1.count()).isEqualTo(2L);
        }

        // Verify H2 persistent database file was created on disk
        assertThat(Files.exists(tempDir.resolve("securecode_dev.mv.db"))).isTrue();

        // Startup #2: Restart against the same file-based H2 database
        try (ConfigurableApplicationContext ctx2 = startDevContext(jdbcUrl)) {
            int port2 = ((ServletWebServerApplicationContext) ctx2).getWebServer().getPort();
            HttpClient client2 = newCookieClient();

            UserRepository repo2 = ctx2.getBean(UserRepository.class);
            assertThat(repo2.findByUsername("user")).isPresent();
            assertThat(repo2.findByUsername(registeredUsername)).isPresent();
            assertThat(repo2.count())
                    .as("DevelopmentDataInitializer must not create duplicate 'user' entries across restarts")
                    .isEqualTo(2L);

            // Registered user can still log in after restart
            loginAndVerifyDashboard(client2, port2, registeredUsername, registeredPassword);

            // Seeded dev user can also still log in after restart
            HttpClient seedClient = newCookieClient();
            loginAndVerifyDashboard(seedClient, port2, "user", "password");
        }
    }

    private ConfigurableApplicationContext startDevContext(String jdbcUrl) {
        return new SpringApplicationBuilder(SecureCodeLabApplication.class)
                .run(
                        "--spring.profiles.active=dev",
                        "--server.port=0",
                        "--spring.datasource.url=" + jdbcUrl
                );
    }

    private HttpClient newCookieClient() {
        CookieManager cookieManager = new CookieManager();
        cookieManager.setCookiePolicy(CookiePolicy.ACCEPT_ALL);
        return HttpClient.newBuilder()
                .cookieHandler(cookieManager)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    private void registerUser(HttpClient client, int port, String username, String password)
            throws IOException, InterruptedException {
        HttpResponse<String> getForm = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/register")).GET().build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertThat(getForm.statusCode()).isEqualTo(200);
        String csrfToken = extractCsrf(getForm.body());

        String body = "username=" + encode(username)
                + "&password=" + encode(password)
                + "&confirmPassword=" + encode(password)
                + "&_csrf=" + encode(csrfToken);

        HttpResponse<String> postResp = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/register"))
                        .header("Content-Type", "application/x-www-form-urlencoded")
                        .POST(HttpRequest.BodyPublishers.ofString(body))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertThat(postResp.statusCode()).isEqualTo(302);
        assertThat(postResp.headers().firstValue("Location")).hasValueSatisfying(loc -> assertThat(loc).endsWith("/login"));
    }

    private void loginAndVerifyDashboard(HttpClient client, int port, String username, String password)
            throws IOException, InterruptedException {
        HttpResponse<String> getLogin = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/login")).GET().build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertThat(getLogin.statusCode()).isEqualTo(200);
        String csrfToken = extractCsrf(getLogin.body());

        String body = "username=" + encode(username)
                + "&password=" + encode(password)
                + "&_csrf=" + encode(csrfToken);

        HttpResponse<String> loginResp = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/login"))
                        .header("Content-Type", "application/x-www-form-urlencoded")
                        .POST(HttpRequest.BodyPublishers.ofString(body))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertThat(loginResp.statusCode()).isEqualTo(302);
        assertThat(loginResp.headers().firstValue("Location")).hasValueSatisfying(loc -> assertThat(loc).endsWith("/"));

        HttpResponse<String> homeResp = client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/")).GET().build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertThat(homeResp.statusCode()).isEqualTo(200);
        assertThat(homeResp.body()).contains("SecureCode Lab");
    }

    private String extractCsrf(String html) {
        Matcher m = CSRF_PATTERN.matcher(html);
        assertThat(m.find()).as("CSRF token should be present in rendered HTML form").isTrue();
        return m.group(1);
    }

    private String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
