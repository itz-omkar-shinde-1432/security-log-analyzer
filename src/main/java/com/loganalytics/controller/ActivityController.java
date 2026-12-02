package com.loganalytics.controller;

import com.loganalytics.dto.ApiResponse;
import com.loganalytics.engine.ThreatDetectionEngine;
import com.loganalytics.model.LogEntry;
import com.loganalytics.service.LogService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;

@RestController
@RequestMapping("/svc/activity")
public class ActivityController {

    private final LogService logService;
    private final ThreatDetectionEngine threatDetectionEngine;

    public ActivityController(LogService logService, ThreatDetectionEngine threatDetectionEngine) {
        this.logService = logService;
        this.threatDetectionEngine = threatDetectionEngine;
    }

    @PostMapping("/search")
    public ResponseEntity<ApiResponse<?>> search(
            @RequestBody(required = false) Map<String, String> body,
            HttpServletRequest request,
            HttpSession session) {

        Map<String, String> payload = safeBody(body);
        String query = payload.getOrDefault("query", "");
        long startTime = System.currentTimeMillis();

        LogEntry entry = logService.createLog(
                "ACTIVITY", getClientIp(request), getSessionUser(session), "SEARCH",
                truncate("Search query: " + query, 1000),
                "SUCCESS", getUserAgent(request), "/svc/activity/search", 200,
                System.currentTimeMillis() - startTime
        );
        threatDetectionEngine.analyzeLog(entry);

        Map<String, Object> results = new LinkedHashMap<>();
        results.put("query", query);
        results.put("resultCount", ThreadLocalRandom.current().nextInt(50));
        results.put("timeTaken", (System.currentTimeMillis() - startTime) + "ms");

        return ResponseEntity.ok(ApiResponse.ok("Search completed", results));
    }

    @PostMapping("/submit-form")
    public ResponseEntity<ApiResponse<?>> submitForm(
            @RequestBody(required = false) Map<String, String> body,
            HttpServletRequest request,
            HttpSession session) {

        Map<String, String> payload = safeBody(body);
        String formData = truncate(payload.toString(), 900);

        LogEntry entry = logService.createLog(
                "ACTIVITY", getClientIp(request), getSessionUser(session), "FORM_SUBMIT",
                "Form submitted with data: " + formData,
                "SUCCESS", getUserAgent(request), "/svc/activity/submit-form", 200, null
        );
        threatDetectionEngine.analyzeLog(entry);

        return ResponseEntity.ok(ApiResponse.ok("Form submitted successfully", payload));
    }

    @GetMapping("/page-visit")
    public ResponseEntity<ApiResponse<Void>> pageVisit(
            @RequestParam(defaultValue = "/") String page,
            HttpServletRequest request,
            HttpSession session) {

        long simulatedLatency = ThreadLocalRandom.current().nextLong(50, 550);

        LogEntry entry = logService.createLog(
                "ACTIVITY", getClientIp(request), getSessionUser(session), "PAGE_VISIT",
                truncate("User visited page: " + page, 1000),
                "SUCCESS", getUserAgent(request), truncate(page, 150), 200, simulatedLatency
        );
        threatDetectionEngine.analyzeLog(entry);

        return ResponseEntity.ok(ApiResponse.ok("Visit logged"));
    }

    @PostMapping("/download")
    public ResponseEntity<ApiResponse<?>> downloadFile(
            @RequestBody(required = false) Map<String, String> body,
            HttpServletRequest request,
            HttpSession session) {

        String filename = safeBody(body).getOrDefault("filename", "unknown");

        LogEntry entry = logService.createLog(
                "ACTIVITY", getClientIp(request), getSessionUser(session), "FILE_DOWNLOAD",
                truncate("File download requested: " + filename, 1000),
                "SUCCESS", getUserAgent(request), "/svc/activity/download", 200, null
        );
        threatDetectionEngine.analyzeLog(entry);

        Map<String, String> result = new LinkedHashMap<>();
        result.put("filename", filename);
        result.put("status", "Download initiated");

        return ResponseEntity.ok(ApiResponse.ok("Download started", result));
    }

    @PostMapping("/simulate-attack")
    public ResponseEntity<ApiResponse<Void>> simulateAttack(
            @RequestBody(required = false) Map<String, String> body,
            HttpServletRequest request,
            HttpSession session) {

        Map<String, String> payload = safeBody(body);
        String attackType = payload.getOrDefault("attackType", "BRUTE_FORCE").trim().toUpperCase();
        String targetUser = truncate(payload.getOrDefault("targetUser", "admin"), 50);
        String ip = getClientIp(request);
        String userAgent = getUserAgent(request);

        switch (attackType) {
            case "BRUTE_FORCE" -> {
                // Exceeds BRUTE_FORCE_THRESHOLD (5) to prove alert creation + deduplication
                for (int i = 1; i <= 7; i++) {
                    LogEntry entry = logService.createLog(
                            "AUTH", ip, targetUser, "LOGIN_FAILED",
                            "Simulated brute force attempt #" + i + " on user: " + targetUser,
                            "FAILED", userAgent, "/api/auth/login", 401, null
                    );
                    threatDetectionEngine.analyzeLog(entry);
                }
            }
            case "SQL_INJECTION" -> {
                String sqlPayload = "' OR 1=1; DROP TABLE users; --";
                LogEntry entry = logService.createLog(
                        "ACTIVITY", ip, getSessionUser(session), "SEARCH",
                        "SQL_INJECTION attempt detected. Query: " + sqlPayload,
                        "BLOCKED", userAgent, truncate("/svc/activity/search?q=" + sqlPayload, 150), 400, null
                );
                threatDetectionEngine.analyzeLog(entry);
            }
            case "XSS" -> {
                String xssPayload = "<script>alert('XSS')</script>";
                LogEntry entry = logService.createLog(
                        "ACTIVITY", ip, getSessionUser(session), "FORM_SUBMIT",
                        "XSS payload detected in form: " + xssPayload,
                        "BLOCKED", userAgent, "/svc/activity/submit-form", 400, null
                );
                threatDetectionEngine.analyzeLog(entry);
            }
            case "PATH_TRAVERSAL" -> {
                String traversalPath = "../../etc/passwd";
                LogEntry entry = logService.createLog(
                        "ACTIVITY", ip, getSessionUser(session), "FILE_ACCESS",
                        "Path traversal attempt: " + traversalPath,
                        "BLOCKED", userAgent, "/files/" + traversalPath, 403, null
                );
                threatDetectionEngine.analyzeLog(entry);
            }
            default -> {
                return ResponseEntity.badRequest()
                        .body(ApiResponse.error("Unsupported attack type: " + attackType));
            }
        }

        return ResponseEntity.ok(ApiResponse.ok("Attack simulation completed. Check dashboard for alerts."));
    }

    private String getSessionUser(HttpSession session) {
        Object user = (session != null) ? session.getAttribute("username") : null;
        return user != null ? truncate(user.toString(), 50) : "ANONYMOUS";
    }

    private String getClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return truncate(forwarded.split(",")[0].trim(), 45); // First IP in proxy chain is original client
        }
        return truncate(request.getRemoteAddr(), 45);
    }

    private String getUserAgent(HttpServletRequest request) {
        return truncate(request.getHeader("User-Agent"), 255);
    }

    private Map<String, String> safeBody(Map<String, String> body) {
        return body != null ? body : Map.of();
    }

    private String truncate(String value, int maxLength) {
        if (value == null) return null;
        return value.length() > maxLength ? value.substring(0, maxLength) : value;
    }
}