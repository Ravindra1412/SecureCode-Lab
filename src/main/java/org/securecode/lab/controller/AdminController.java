/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.controller;

import jakarta.servlet.http.HttpServletRequest;
import org.securecode.lab.audit.SecurityAuditService;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Controller serving the administrative console.
 * Protected by Spring Security authorization rules requiring ROLE_ADMIN.
 * Emits ADMIN_CONSOLE_ACCESS audit events upon authorized access.
 */
@Controller
public class AdminController {

    private final SecurityAuditService securityAuditService;

    public AdminController(SecurityAuditService securityAuditService) {
        this.securityAuditService = securityAuditService;
    }

    @GetMapping("/admin")
    public String adminConsole(Authentication authentication, HttpServletRequest request) {
        String username = (authentication != null && authentication.getName() != null)
                ? authentication.getName()
                : "[UNKNOWN]";
        String clientIp = (request != null && request.getRemoteAddr() != null)
                ? request.getRemoteAddr()
                : "[UNKNOWN_IP]";

        securityAuditService.logAdminConsoleAccess(username, "ROLE_ADMIN", "/admin", clientIp);
        return "admin";
    }

}
