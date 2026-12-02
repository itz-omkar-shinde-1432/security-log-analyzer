package com.loganalytics.controller;

import com.loganalytics.dto.ApiResponse;
import com.loganalytics.dto.LoginRequest;
import com.loganalytics.dto.RegisterRequest;
import com.loganalytics.engine.ThreatDetectionEngine;
import com.loganalytics.model.AppUser;
import com.loganalytics.model.LogEntry;
import com.loganalytics.service.LogService;
import com.loganalytics.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;
import java.util.Optional;

@RestController
@RequestMapping("/svc/auth")
public class AuthController {

    private final UserService userService;
    private final LogService logService;
    private final ThreatDetectionEngine threatDetectionEngine;

    public AuthController(UserService userService,
                          LogService logService,
                          ThreatDetectionEngine threatDetectionEngine) {
        this.userService = userService;
        this.logService = logService;
        this.threatDetectionEngine = threatDetectionEngine;
    }

    @PostMapping("/login")
    public ResponseEntity<ApiResponse<?>> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest httpRequest) {

        String ip = getClientIp(httpRequest);
        String userAgent = getUserAgent(httpRequest);
        String attemptedUser = truncate(request.getUsername().trim(), 50);

        Optional<AppUser> userOpt = userService.authenticate(attemptedUser, request.getPassword());

        if (userOpt.isPresent()) {
            AppUser user = userOpt.get();

            // Rotate session ID on privilege elevation to prevent session fixation
            HttpSession session = httpRequest.getSession(true);
            httpRequest.changeSessionId();
            session.setAttribute("username", user.getUsername());
            session.setAttribute("role", user.getRole());

            LogEntry entry = logService.createLog(
                    "AUTH", ip, user.getUsername(), "LOGIN_SUCCESS",
                    "User logged in successfully from " + ip,
                    "SUCCESS", userAgent, "/svc/auth/login", HttpStatus.OK.value(), null
            );
            threatDetectionEngine.analyzeLog(entry);

            Map<String, Object> userData = Map.of(
                    "username", user.getUsername(),
                    "role", user.getRole(),
                    "email", user.getEmail()
            );
            return ResponseEntity.ok(ApiResponse.ok("Login successful", userData));
        }

        LogEntry failedEntry = logService.createLog(
                "AUTH", ip, attemptedUser, "LOGIN_FAILED",
                "Failed login attempt for user: " + attemptedUser + " from IP: " + ip,
                "FAILED", userAgent, "/svc/auth/login", HttpStatus.UNAUTHORIZED.value(), null
        );
        threatDetectionEngine.analyzeLog(failedEntry);

        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(ApiResponse.error("Invalid username or password"));
    }

    @PostMapping("/register")
    public ResponseEntity<ApiResponse<?>> register(
            @Valid @RequestBody RegisterRequest request,
            HttpServletRequest httpRequest) {

        String ip = getClientIp(httpRequest);
        String userAgent = getUserAgent(httpRequest);
        String username = truncate(request.getUsername().trim(), 50);

        if (userService.usernameExists(username)) {
            LogEntry entry = logService.createLog(
                    "AUTH", ip, username, "REGISTER_FAILED",
                    "Registration attempt with existing username: " + username,
                    "FAILED", userAgent, "/svc/auth/register", HttpStatus.CONFLICT.value(), null
            );
            threatDetectionEngine.analyzeLog(entry);
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(ApiResponse.error("Username already exists"));
        }

        if (userService.emailExists(request.getEmail())) {
            LogEntry entry = logService.createLog(
                    "AUTH", ip, username, "REGISTER_FAILED",
                    "Registration attempt with existing email for user: " + username,
                    "FAILED", userAgent, "/svc/auth/register", HttpStatus.CONFLICT.value(), null
            );
            threatDetectionEngine.analyzeLog(entry);
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(ApiResponse.error("Email already in use"));
        }

        AppUser newUser = userService.registerUser(username, request.getPassword(), request.getEmail());

        LogEntry entry = logService.createLog(
                "AUTH", ip, newUser.getUsername(), "REGISTER_SUCCESS",
                "New user registered: " + newUser.getUsername() + " (" + newUser.getEmail() + ")",
                "SUCCESS", userAgent, "/svc/auth/register", HttpStatus.CREATED.value(), null
        );
        threatDetectionEngine.analyzeLog(entry);

        Map<String, String> userData = Map.of(
                "username", newUser.getUsername(),
                "email", newUser.getEmail()
        );
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(ApiResponse.ok("Registration successful", userData));
    }

    @PostMapping("/logout")
    public ResponseEntity<ApiResponse<Void>> logout(HttpServletRequest httpRequest) {
        HttpSession session = httpRequest.getSession(false); // Avoid creating a session just to destroy it

        if (session != null) {
            Object userAttr = session.getAttribute("username");
            if (userAttr != null) {
                String username = truncate(userAttr.toString(), 50);
                LogEntry entry = logService.createLog(
                        "AUTH", getClientIp(httpRequest), username, "LOGOUT",
                        "User logged out: " + username,
                        "SUCCESS", getUserAgent(httpRequest), "/svc/auth/logout", HttpStatus.OK.value(), null
                );
                threatDetectionEngine.analyzeLog(entry);
            }
            session.invalidate();
        }

        return ResponseEntity.ok(ApiResponse.ok("Logged out successfully"));
    }

    @GetMapping("/session")
    public ResponseEntity<ApiResponse<?>> getSession(HttpServletRequest httpRequest) {
        HttpSession session = httpRequest.getSession(false);
        if (session != null && session.getAttribute("username") != null) {
            String username = session.getAttribute("username").toString();
            Object roleAttr = session.getAttribute("role");
            String role = roleAttr != null ? roleAttr.toString() : "USER";

            return ResponseEntity.ok(ApiResponse.ok("Session active", Map.of(
                    "username", username,
                    "role", role
            )));
        }
        return ResponseEntity.ok(ApiResponse.ok("No active session", null));
    }

    private String getClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return truncate(forwarded.split(",")[0].trim(), 45);
        }
        return truncate(request.getRemoteAddr(), 45);
    }

    private String getUserAgent(HttpServletRequest request) {
        return truncate(request.getHeader("User-Agent"), 255);
    }

    private String truncate(String value, int maxLength) {
        if (value == null) return null;
        return value.length() > maxLength ? value.substring(0, maxLength) : value;
    }
}