package com.loganalytics.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "log_entries", indexes = {
        @Index(name = "idx_log_ip", columnList = "ipAddress"),
        @Index(name = "idx_log_timestamp", columnList = "timestamp")
})
public class LogEntry {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 30)
    private String logType; // AUTH, API, SECURITY, SYSTEM

    @Column(nullable = false, length = 45) // 45 chars supports both IPv4 and IPv6
    private String ipAddress;

    @Column(nullable = false, length = 50)
    private String username;

    @Column(nullable = false, length = 100)
    private String action;

    @Column(length = 1000) // Stores raw payload, query params, or error details
    private String details;

    @Column(nullable = false, length = 20)
    private String status; // SUCCESS, FAILURE, BLOCKED

    @Column(nullable = false)
    private LocalDateTime timestamp;

    @Column(length = 255)
    private String userAgent;

    @Column(length = 150)
    private String endpoint;

    private Integer responseCode; // Nullable for non-HTTP internal events

    private Long responseTimeMs; // Tracks latency spikes / DoS anomalies

    public LogEntry() {}

    public LogEntry(String logType, String ipAddress, String username, String action,
                    String details, String status, String userAgent, String endpoint,
                    Integer responseCode, Long responseTimeMs) {
        this.logType = logType;
        this.ipAddress = ipAddress;
        this.username = username;
        this.action = action;
        this.details = details;
        this.status = status;
        this.userAgent = userAgent;
        this.endpoint = endpoint;
        this.responseCode = responseCode;
        this.responseTimeMs = responseTimeMs;
        this.timestamp = LocalDateTime.now();
    }

    @PrePersist
    protected void onCreate() {
        if (this.timestamp == null) {
            this.timestamp = LocalDateTime.now();
        }
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getLogType() { return logType; }
    public void setLogType(String logType) { this.logType = logType; }
    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }
    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }
    public String getAction() { return action; }
    public void setAction(String action) { this.action = action; }
    public String getDetails() { return details; }
    public void setDetails(String details) { this.details = details; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public LocalDateTime getTimestamp() { return timestamp; }
    public void setTimestamp(LocalDateTime timestamp) { this.timestamp = timestamp; }
    public String getUserAgent() { return userAgent; }
    public void setUserAgent(String userAgent) { this.userAgent = userAgent; }
    public String getEndpoint() { return endpoint; }
    public void setEndpoint(String endpoint) { this.endpoint = endpoint; }
    public Integer getResponseCode() { return responseCode; }
    public void setResponseCode(Integer responseCode) { this.responseCode = responseCode; }
    public Long getResponseTimeMs() { return responseTimeMs; }
    public void setResponseTimeMs(Long responseTimeMs) { this.responseTimeMs = responseTimeMs; }
}