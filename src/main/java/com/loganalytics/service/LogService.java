package com.loganalytics.service;

import com.loganalytics.model.LogEntry;
import com.loganalytics.repository.LogEntryRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@Transactional(readOnly = true) // Skips Hibernate dirty-checking for read-heavy dashboard queries
public class LogService {

    private final LogEntryRepository logEntryRepository;

    public LogService(LogEntryRepository logEntryRepository) {
        this.logEntryRepository = logEntryRepository;
    }

    @Transactional
    public LogEntry saveLog(LogEntry entry) {
        return logEntryRepository.save(entry);
    }

    @Transactional
    public LogEntry createLog(String logType, String ipAddress, String username,
                              String action, String details, String status,
                              String userAgent, String endpoint, Integer responseCode, Long responseTimeMs) {
        LogEntry entry = new LogEntry(
                logType, ipAddress, username, action,
                details, status, userAgent, endpoint, responseCode, responseTimeMs
        );
        return logEntryRepository.save(entry);
    }

    public List<LogEntry> getAllLogs() {
        return logEntryRepository.findAllByOrderByTimestampDesc();
    }

    public List<LogEntry> getRecentLogs() {
        return logEntryRepository.findTop100ByOrderByTimestampDesc(); // Bounds memory usage for live feed
    }

    public List<LogEntry> getLogsByType(String logType) {
        return logEntryRepository.findByLogTypeOrderByTimestampDesc(logType);
    }

    public List<LogEntry> getLogsByUsername(String username) {
        return logEntryRepository.findByUsernameOrderByTimestampDesc(username);
    }

    public List<LogEntry> getFailedLoginAttempts(String ipAddress, int minutes) {
        LocalDateTime since = LocalDateTime.now().minusMinutes(minutes);
        return logEntryRepository.findByIpAddressAndActionAndTimestampAfter(ipAddress, "LOGIN_FAILED", since);
    }

    public List<LogEntry> getRecentLogsFromIp(String ipAddress, int minutes) {
        LocalDateTime since = LocalDateTime.now().minusMinutes(minutes);
        return logEntryRepository.findByIpAddressAndTimestampAfter(ipAddress, since);
    }

    public List<LogEntry> getSqlInjectionAttempts() {
        return logEntryRepository.findByDetailsContaining("SQL_INJECTION");
    }

    public Map<String, Object> getDashboardStats() {
        Map<String, Object> stats = new LinkedHashMap<>();

        LocalDateTime now = LocalDateTime.now();
        LocalDateTime oneHourAgo = now.minusHours(1);
        LocalDateTime oneDayAgo = now.minusDays(1);
        LocalDateTime thirtyMinsAgo = now.minusMinutes(30);

        stats.put("totalLogs", logEntryRepository.count());
        stats.put("logsLastHour", logEntryRepository.countSince(oneHourAgo));
        stats.put("logsLastDay", logEntryRepository.countSince(oneDayAgo));
        stats.put("failedLoginsLastHour", logEntryRepository.countByStatusAndTimestampAfter("FAILED", oneHourAgo));
        stats.put("logsByType", toCountMap(logEntryRepository.countByLogType()));
        stats.put("logsByStatus", toCountMap(logEntryRepository.countByStatus()));
        stats.put("topIpAddresses", logEntryRepository.topIpAddressesSince(thirtyMinsAgo));

        return stats;
    }

    // Converts JPQL GROUP BY Object[] rows into a clean key-count map for JSON serialization
    private Map<String, Long> toCountMap(List<Object[]> rows) {
        Map<String, Long> result = new LinkedHashMap<>();
        for (Object[] row : rows) {
            if (row[0] != null && row[1] != null) {
                result.put(row[0].toString(), ((Number) row[1]).longValue());
            }
        }
        return result;
    }
}