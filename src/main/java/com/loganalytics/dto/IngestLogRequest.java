package com.loganalytics.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public class IngestLogRequest {

    @NotBlank(message = "category is required")
    @Size(max = 30)
    private String category; // e.g., AUTH, HTTP, API, SYSTEM

    @Size(max = 45)
    private String sourceIp; // Optional; falls back to client IP if omitted

    @Size(max = 50)
    private String username;

    @NotBlank(message = "eventType is required")
    @Size(max = 50)
    private String eventType; // e.g., LOGIN_FAILED, API_REQUEST, FILE_ACCESS

    @NotBlank(message = "message is required")
    @Size(max = 1000)
    private String message;

    @NotBlank(message = "status is required")
    @Size(max = 20)
    private String status; // e.g., SUCCESS, FAILED, BLOCKED

    @Size(max = 255)
    private String userAgent;

    @Size(max = 255)
    private String endpoint;

    private Integer httpStatus;

    @Size(max = 1000)
    private String payload;

    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }

    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getEventType() { return eventType; }
    public void setEventType(String eventType) { this.eventType = eventType; }

    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }

    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }

    public String getUserAgent() { return userAgent; }
    public void setUserAgent(String userAgent) { this.userAgent = userAgent; }

    public String getEndpoint() { return endpoint; }
    public void setEndpoint(String endpoint) { this.endpoint = endpoint; }

    public Integer getHttpStatus() { return httpStatus; }
    public void setHttpStatus(Integer httpStatus) { this.httpStatus = httpStatus; }

    public String getPayload() { return payload; }
    public void setPayload(String payload) { this.payload = payload; }
}