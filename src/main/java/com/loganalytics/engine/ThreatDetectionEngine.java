package com.loganalytics.engine;

import com.loganalytics.model.LogEntry;
import com.loganalytics.model.ThreatAlert;
import com.loganalytics.repository.LogEntryRepository;
import com.loganalytics.repository.ThreatAlertRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

@Component
public class ThreatDetectionEngine {

    private static final Logger log = LoggerFactory.getLogger(ThreatDetectionEngine.class);

    private static final int BRUTE_FORCE_THRESHOLD = 5;
    private static final int BRUTE_FORCE_WINDOW_MINUTES = 5;
    private static final int RATE_LIMIT_THRESHOLD = 50;
    private static final int ANOMALY_THRESHOLD = 30;
    private static final int ANOMALY_WINDOW_MINUTES = 5;

    // Pre-compiled regex signatures avoid recompiling patterns on every incoming log
    private static final Pattern SQL_INJECTION_PATTERN = Pattern.compile(
            "(?i)(union\\s+select|drop\\s+table|insert\\s+into|delete\\s+from|" +
            "select\\s+\\*|exec\\s*\\(|execute\\s*\\(|xp_cmdshell|information_schema|" +
            "or\\s+1\\s*=\\s*1|or\\s+'1'\\s*=\\s*'1|--\\s*$|;\\s*drop|;\\s*delete)"
    );

    private static final Pattern XSS_PATTERN = Pattern.compile(
            "(?i)(<script|javascript:|onerror=|onload=|eval\\(|alert\\(|document\\.cookie|<iframe|<img\\s+src=)"
    );

    private static final Pattern PATH_TRAVERSAL_PATTERN = Pattern.compile(
            "(?i)(\\.\\./|\\.\\.\\\\|%2e%2e%2f|%252e%252e%252f)"
    );

    // Thread-safe in-memory counter for 1-minute per-IP request bursts
    private final Map<String, Integer> ipRequestCounts = new ConcurrentHashMap<>();

    private final LogEntryRepository logEntryRepository;
    private final ThreatAlertRepository threatAlertRepository;

    public ThreatDetectionEngine(LogEntryRepository logEntryRepository,
                                 ThreatAlertRepository threatAlertRepository) {
        this.logEntryRepository = logEntryRepository;
        this.threatAlertRepository = threatAlertRepository;
    }

    public void analyzeLog(LogEntry entry) {
        if (entry == null || entry.getIpAddress() == null) {
            return;
        }
        detectBruteForce(entry);
        detectSqlInjection(entry);
        detectXss(entry);
        detectPathTraversal(entry);
        trackRequestRate(entry);
    }

    private void detectBruteForce(LogEntry entry) {
        if (!"LOGIN_FAILED".equals(entry.getAction())) {
            return;
        }

        LocalDateTime windowStart = LocalDateTime.now().minusMinutes(BRUTE_FORCE_WINDOW_MINUTES);
        List<LogEntry> recentFailures = logEntryRepository.findByIpAddressAndActionAndTimestampAfter(
                entry.getIpAddress(), "LOGIN_FAILED", windowStart
        );

        if (recentFailures.size() >= BRUTE_FORCE_THRESHOLD) {
            String desc = String.format(
                    "Brute force detected: %d failed logins from %s in %d minutes targeting '%s'",
                    recentFailures.size(), entry.getIpAddress(), BRUTE_FORCE_WINDOW_MINUTES, entry.getUsername()
            );
            raiseAlert("BRUTE_FORCE", "HIGH", entry.getIpAddress(), entry.getUsername(), desc, "/login");
        }
    }

    private void detectSqlInjection(LogEntry entry) {
        String details = safeText(entry.getDetails());
        String endpoint = safeText(entry.getEndpoint());

        if (SQL_INJECTION_PATTERN.matcher(details).find() || SQL_INJECTION_PATTERN.matcher(endpoint).find()) {
            String snippet = details.length() > 200 ? details.substring(0, 200) + "..." : details;
            String desc = String.format(
                    "SQL Injection signature matched from %s on '%s'. Payload: %s",
                    entry.getIpAddress(), endpoint, snippet
            );
            raiseAlert("SQL_INJECTION", "CRITICAL", entry.getIpAddress(), entry.getUsername(), desc, entry.getEndpoint());
        }
    }

    private void detectXss(LogEntry entry) {
        String details = safeText(entry.getDetails());
        String endpoint = safeText(entry.getEndpoint());

        if (XSS_PATTERN.matcher(details).find() || XSS_PATTERN.matcher(endpoint).find()) {
            String desc = String.format(
                    "XSS payload detected from %s targeting endpoint '%s'",
                    entry.getIpAddress(), endpoint
            );
            raiseAlert("XSS_ATTACK", "HIGH", entry.getIpAddress(), entry.getUsername(), desc, entry.getEndpoint());
        }
    }

    private void detectPathTraversal(LogEntry entry) {
        String endpoint = safeText(entry.getEndpoint());
        String details = safeText(entry.getDetails());

        if (PATH_TRAVERSAL_PATTERN.matcher(endpoint).find() || PATH_TRAVERSAL_PATTERN.matcher(details).find()) {
            String desc = String.format(
                    "Directory traversal sequence detected from %s on path '%s'",
                    entry.getIpAddress(), endpoint
            );
            raiseAlert("PATH_TRAVERSAL", "HIGH", entry.getIpAddress(), entry.getUsername(), desc, entry.getEndpoint());
        }
    }

    private void trackRequestRate(LogEntry entry) {
        ipRequestCounts.merge(entry.getIpAddress(), 1, Integer::sum); // Atomic increment per IP
    }

    @Scheduled(fixedRate = 60_000) // Runs every 1 minute to catch rapid request floods
    public void checkRateLimits() {
        for (String ip : ipRequestCounts.keySet()) {
            Integer count = ipRequestCounts.remove(ip); // Atomic drain avoids wiping concurrent requests
            if (count != null && count >= RATE_LIMIT_THRESHOLD) {
                String desc = String.format(
                        "Potential DDoS/flood detected: %d requests from %s in 1 minute (limit: %d)",
                        count, ip, RATE_LIMIT_THRESHOLD
                );
                raiseAlert("DDOS_ATTEMPT", "CRITICAL", ip, "UNKNOWN", desc, "/*");
            }
        }
    }

    @Scheduled(fixedRate = 300_000) // Runs every 5 minutes for broader traffic spike correlation
    public void detectAnomalousPatterns() {
        LocalDateTime windowStart = LocalDateTime.now().minusMinutes(ANOMALY_WINDOW_MINUTES);
        List<Object[]> topIps = logEntryRepository.topIpAddressesSince(windowStart);

        for (Object[] row : topIps) {
            String ip = (String) row[0];
            long count = ((Number) row[1]).longValue();

            if (count > ANOMALY_THRESHOLD) {
                String desc = String.format(
                        "Anomalous traffic spike: %d requests from %s in the last %d minutes",
                        count, ip, ANOMALY_WINDOW_MINUTES
                );
                raiseAlert("ANOMALOUS_TRAFFIC", "MEDIUM", ip, "UNKNOWN", desc, "/*");
            }
        }
    }

    // Deduplicates active alerts by (threatType + IP) to prevent SOC alert fatigue
    private void raiseAlert(String threatType, String severity, String ip,
                            String username, String description, String endpoint) {
        Optional<ThreatAlert> existing = threatAlertRepository
                .findByThreatTypeAndIpAddressAndResolvedFalse(threatType, ip);

        if (existing.isPresent()) {
            ThreatAlert alert = existing.get();
            alert.setOccurrenceCount(alert.getOccurrenceCount() + 1);
            threatAlertRepository.save(alert);
            log.warn("Updated active {} alert for IP {} (count: {})", threatType, ip, alert.getOccurrenceCount());
        } else {
            ThreatAlert alert = new ThreatAlert(threatType, severity, ip, username, description, endpoint);
            threatAlertRepository.save(alert);
            log.warn("Raised new {} [{}] alert for IP {}", threatType, severity, ip);
        }
    }

    private String safeText(String value) {
        return value != null ? value : "";
    }
}