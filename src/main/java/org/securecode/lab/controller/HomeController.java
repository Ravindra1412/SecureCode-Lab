/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Controller serving the primary application landing page for SecureCode Lab.
 *
 * Resolves the root web context ("/") to the index view template, where authenticated
 * users can access administrative controls, user registration links, and session termination.
 */
@Controller
public class HomeController {

    private static final String VIEW_HOME = "index";

    /**
     * Handles incoming GET requests to the root path and renders the home view.
     *
     * @return logical view name for the application homepage
     */
    @GetMapping("/")
    public String showHomePage() {
        return VIEW_HOME;
    }

}
