package com.loganalytics.controller;

import com.loganalytics.dto.ApiResponse;
import com.loganalytics.dto.IngestLogRequest;
import com.loganalytics.engine.ThreatDetectionEngine;
import com.loganalytics.model.LogEntry;
import com.loganalytics.service.LogService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;

@RestController
@RequestMapping("/svc/logs")
public class LogIngestController {

    private final LogService logService;
    private final ThreatDetectionEngine threatDetectionEngine;
    private final String expectedApiKey;

    public LogIngestController(LogService logService,
                               ThreatDetectionEngine threatDetectionEngine,
                               @Value("${app.ingest.api-key:dev-ingest-key-change-in-prod}") String expectedApiKey) {
        this.logService = logService;
        this.threatDetectionEngine = threatDetectionEngine;
        this.expectedApiKey = expectedApiKey;
    }

    @PostMapping("/ingest")
    @SuppressWarnings("rawtypes")
    public ResponseEntity ingestLog(
            @RequestHeader(value = "X-API-Key", required = false) String providedKey,
            @Valid @RequestBody IngestLogRequest request,
            HttpServletRequest httpRequest) {

        if (!isValidApiKey(providedKey)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(ApiResponse.error("Invalid or missing X-API-Key"));
        }

        String ip = (request.getSourceIp() != null && !request.getSourceIp().isBlank())
                ? truncate(request.getSourceIp().trim(), 45)
                : getClientIp(httpRequest);

        String userAgent = (request.getUserAgent() != null && !request.getUserAgent().isBlank())
                ? truncate(request.getUserAgent(), 255)
                : truncate(httpRequest.getHeader("User-Agent"), 255);

        String username = (request.getUsername() != null && !request.getUsername().isBlank())
                ? truncate(request.getUsername().trim(), 50)
                : "external-agent";

        String details = request.getMessage();
        if (request.getPayload() != null && !request.getPayload().isBlank()) {
            details = details + " | payload: " + request.getPayload();
        }

        LogEntry saved = logService.createLog(
                truncate(request.getCategory().trim().toUpperCase(), 30),
                ip,
                username,
                truncate(request.getEventType().trim().toUpperCase(), 100),
                truncate(details, 1000),
                truncate(request.getStatus().trim().toUpperCase(), 20),
                userAgent,
                truncate(request.getEndpoint(), 150),
                request.getHttpStatus(),
                0L
        );

        threatDetectionEngine.analyzeLog(saved);

        return ResponseEntity.status(HttpStatus.CREATED)
                .body(ApiResponse.ok("Log ingested", Map.of(
                        "logId", saved.getId(),
                        "logType", saved.getLogType(),
                        "action", saved.getAction()
                )));
    }

    private boolean isValidApiKey(String providedKey) {
        if (providedKey == null || providedKey.isBlank()) {
            return false;
        }
        byte[] a = providedKey.getBytes(StandardCharsets.UTF_8);
        byte[] b = expectedApiKey.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(a, b);
    }

    private String getClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return truncate(forwarded.split(",")[0].trim(), 45);
        }
        return truncate(request.getRemoteAddr(), 45);
    }

    private String truncate(String value, int maxLength) {
        if (value == null) {
            return null;
        }
        return value.length() > maxLength ? value.substring(0, maxLength) : value;
    }
}