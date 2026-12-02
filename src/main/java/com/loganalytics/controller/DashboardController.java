package com.loganalytics.controller;

import com.loganalytics.dto.ApiResponse;
import com.loganalytics.model.LogEntry;
import com.loganalytics.model.ThreatAlert;
import com.loganalytics.service.LogService;
import com.loganalytics.service.ThreatAlertService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/svc/dashboard")
public class DashboardController {

    private final LogService logService;
    private final ThreatAlertService threatAlertService;

    public DashboardController(LogService logService, ThreatAlertService threatAlertService) {
        this.logService = logService;
        this.threatAlertService = threatAlertService;
    }

    @GetMapping("/stats")
    public ResponseEntity<ApiResponse<?>> getStats() {
        return ResponseEntity.ok(ApiResponse.ok("Stats fetched", logService.getDashboardStats()));
    }

    @GetMapping("/threats")
    public ResponseEntity<ApiResponse<?>> getThreatSummary() {
        return ResponseEntity.ok(ApiResponse.ok("Threat summary fetched", threatAlertService.getThreatSummary()));
    }

    @GetMapping("/alerts")
    public ResponseEntity<ApiResponse<List<ThreatAlert>>> getAlerts(
            @RequestParam(defaultValue = "all") String filter) {

        List<ThreatAlert> alerts = switch (filter.trim().toLowerCase()) {
            case "active" -> threatAlertService.getActiveAlerts();
            case "critical" -> threatAlertService.getAlertsBySeverity("CRITICAL");
            case "high" -> threatAlertService.getAlertsBySeverity("HIGH");
            case "medium" -> threatAlertService.getAlertsBySeverity("MEDIUM");
            case "low" -> threatAlertService.getAlertsBySeverity("LOW");
            default -> threatAlertService.getAllAlerts();
        };

        return ResponseEntity.ok(ApiResponse.ok("Alerts fetched", alerts));
    }

    @PostMapping("/alerts/{id}/resolve")
    public ResponseEntity<ApiResponse<ThreatAlert>> resolveAlert(@PathVariable Long id) {
        return threatAlertService.resolveAlert(id)
                .map(alert -> ResponseEntity.ok(ApiResponse.ok("Alert resolved", alert)))
                .orElseGet(() -> ResponseEntity.status(HttpStatus.NOT_FOUND)
                        .body(ApiResponse.error("Alert not found with id: " + id)));
    }

    @GetMapping("/logs")
    public ResponseEntity<ApiResponse<List<LogEntry>>> getLogs(
            @RequestParam(defaultValue = "all") String type) {

        String cleanType = type.trim();
        List<LogEntry> logs = "all".equalsIgnoreCase(cleanType)
                ? logService.getRecentLogs() // Capped at top 100 to keep live feed responsive
                : logService.getLogsByType(cleanType.toUpperCase());

        return ResponseEntity.ok(ApiResponse.ok("Logs fetched", logs));
    }
}