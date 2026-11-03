/*
 * SecureCode Lab — Application Security Testing Platform
 * Copyright (c) 2026 Ravindra Swami. All rights reserved.
 * SPDX-License-Identifier: LicenseRef-Proprietary
 */

package org.securecode.lab.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.securecode.lab.audit.SecurityAuditService;
import org.securecode.lab.dto.RegistrationForm;
import org.securecode.lab.entity.UserEntity;
import org.securecode.lab.exception.DuplicateUsernameException;
import org.securecode.lab.exception.PasswordPolicyException;
import org.securecode.lab.service.RegistrationService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BeanPropertyBindingResult;
import org.springframework.validation.BindingResult;
import org.springframework.validation.FieldError;
import org.springframework.validation.ObjectError;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;

/**
 * Controller handling user registration form views, submissions, and security auditing.
 */
@Controller
public class RegistrationController {

    private final RegistrationService registrationService;
    private final SecurityAuditService securityAuditService;

    public RegistrationController(RegistrationService registrationService, SecurityAuditService securityAuditService) {
        this.registrationService = registrationService;
        this.securityAuditService = securityAuditService;
    }

    @GetMapping("/register")
    public String showRegistrationForm(Model model) {
        model.addAttribute("registrationForm", new RegistrationForm());
        return "register";
    }

    @PostMapping("/register")
    public String processRegistration(
            @Valid @ModelAttribute("registrationForm") RegistrationForm form,
            BindingResult bindingResult,
            Model model,
            HttpServletRequest request) {

        String clientIp = (request != null && request.getRemoteAddr() != null) ? request.getRemoteAddr() : "[UNKNOWN_IP]";

        if (bindingResult.hasErrors()) {
            securityAuditService.logRegistrationFailure(form.getUsername(), clientIp, "VALIDATION_ERROR");
            return prepareErrorView(form, bindingResult, model);
        }

        try {
            UserEntity registeredUser = registrationService.registerUser(form);
            securityAuditService.logRegistrationSuccess(registeredUser.getUsername(), registeredUser.getRole(), clientIp);
            return "redirect:/login";
        } catch (DuplicateUsernameException ex) {
            securityAuditService.logRegistrationFailure(form.getUsername(), clientIp, "DUPLICATE_USERNAME");
            bindingResult.rejectValue("username", "duplicate.username", ex.getMessage());
            return prepareErrorView(form, bindingResult, model);
        } catch (PasswordPolicyException ex) {
            securityAuditService.logRegistrationFailure(form.getUsername(), clientIp, "PASSWORD_POLICY");
            if (ex.getMessage().contains("do not match")) {
                bindingResult.rejectValue("confirmPassword", "mismatch.password", ex.getMessage());
            } else {
                bindingResult.rejectValue("password", "policy.password", ex.getMessage());
            }
            return prepareErrorView(form, bindingResult, model);
        }
    }

    private String prepareErrorView(RegistrationForm form, BindingResult bindingResult, Model model) {
        form.setPassword(null);
        form.setConfirmPassword(null);

        BeanPropertyBindingResult sanitized = new BeanPropertyBindingResult(form, "registrationForm");
        for (ObjectError error : bindingResult.getAllErrors()) {
            if (error instanceof FieldError fieldError) {
                String field = fieldError.getField();
                if ("password".equals(field) || "confirmPassword".equals(field)) {
                    sanitized.addError(new FieldError(
                            fieldError.getObjectName(),
                            field,
                            null,
                            fieldError.isBindingFailure(),
                            fieldError.getCodes(),
                            fieldError.getArguments(),
                            fieldError.getDefaultMessage()
                    ));
                    continue;
                }
            }
            sanitized.addError(error);
        }
        model.addAttribute(BindingResult.MODEL_KEY_PREFIX + "registrationForm", sanitized);
        return "register";
    }

}
