package com.loganalytics.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.loganalytics.dto.ApiResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

import java.io.IOException;

@Component
public class AdminAccessInterceptor implements HandlerInterceptor {

    private final ObjectMapper objectMapper;

    public AdminAccessInterceptor(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @Override
    public boolean preHandle(HttpServletRequest request,
                             HttpServletResponse response,
                             Object handler) throws IOException {

        String path = request.getRequestURI();
        boolean isApiEndpoint = path.startsWith("/svc/dashboard");

        HttpSession session = request.getSession(false);
        String username = session != null ? (String) session.getAttribute("username") : null;
        String role = session != null ? (String) session.getAttribute("role") : null;

        if (username == null) {
            if (isApiEndpoint) {
                writeJsonError(response, HttpStatus.UNAUTHORIZED, "Authentication required");
                return false;
            }
            response.sendRedirect("/login");
            return false;
        }

        if (!"ADMIN".equalsIgnoreCase(role)) {
            if (isApiEndpoint) {
                writeJsonError(response, HttpStatus.FORBIDDEN, "ADMIN role required");
                return false;
            }
            response.sendRedirect("/dashboard");
            return false;
        }

        return true;
    }

    private void writeJsonError(HttpServletResponse response,
                                HttpStatus status,
                                String message) throws IOException {
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        objectMapper.writeValue(response.getWriter(), ApiResponse.error(message));
    }
}