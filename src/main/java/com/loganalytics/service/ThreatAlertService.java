package com.loganalytics.service;

import com.loganalytics.model.ThreatAlert;
import com.loganalytics.repository.ThreatAlertRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

@Service
@Transactional(readOnly = true) // Optimizes read-heavy alert queries by skipping Hibernate dirty-checking
public class ThreatAlertService {

    private static final Logger log = LoggerFactory.getLogger(ThreatAlertService.class);

    private final ThreatAlertRepository threatAlertRepository;

    public ThreatAlertService(ThreatAlertRepository threatAlertRepository) {
        this.threatAlertRepository = threatAlertRepository;
    }

    public List<ThreatAlert> getAllAlerts() {
        return threatAlertRepository.findAllByOrderByDetectedAtDesc();
    }

    public List<ThreatAlert> getActiveAlerts() {
        return threatAlertRepository.findByResolvedFalseOrderByDetectedAtDesc();
    }

    public List<ThreatAlert> getAlertsBySeverity(String severity) {
        if (severity == null || severity.isBlank()) {
            return List.of();
        }
        return threatAlertRepository.findBySeverityOrderByDetectedAtDesc(severity.trim().toUpperCase());
    }

    @Transactional // Write transaction commits the status change atomically
    public Optional<ThreatAlert> resolveAlert(Long id) {
        return threatAlertRepository.findById(id).map(alert -> {
            alert.setResolved(true);
            ThreatAlert saved = threatAlertRepository.save(alert);
            log.info("Resolved alert #{} ({} from {})", saved.getId(), saved.getThreatType(), saved.getIpAddress());
            return saved;
        });
    }

    public Map<String, Object> getThreatSummary() {
        Map<String, Object> summary = new LinkedHashMap<>();

        summary.put("totalAlerts", threatAlertRepository.count());
        summary.put("activeAlerts", threatAlertRepository.countByResolvedFalse());
        summary.put("criticalAlerts", threatAlertRepository.countBySeverityAndResolvedFalse("CRITICAL"));
        summary.put("highAlerts", threatAlertRepository.countBySeverityAndResolvedFalse("HIGH"));
        summary.put("mediumAlerts", threatAlertRepository.countBySeverityAndResolvedFalse("MEDIUM"));
        summary.put("lowAlerts", threatAlertRepository.countBySeverityAndResolvedFalse("LOW"));
        summary.put("alertsByType", toCountMap(threatAlertRepository.countByThreatType()));
        summary.put("alertsBySeverity", toCountMap(threatAlertRepository.countBySeverity()));
        summary.put("alertsLast24h", threatAlertRepository.countSince(LocalDateTime.now().minusDays(1)));

        return summary;
    }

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