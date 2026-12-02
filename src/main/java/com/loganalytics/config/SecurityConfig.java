package com.loganalytics.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(); // Default strength 10 (salted adaptive hashing)
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .csrf(AbstractHttpConfigurer::disable) // Disabled for REST API and attack-simulation endpoints
            .headers(headers -> headers
                .frameOptions(HeadersConfigurer.FrameOptionsConfig::sameOrigin) // Allows H2 console frames without opening clickjacking
            )
            .authorizeHttpRequests(auth -> auth
                .anyRequest().permitAll() // Session and RBAC checks are enforced in controllers so failed logins get logged
            )
            .formLogin(AbstractHttpConfigurer::disable) // Custom login flow captures IP and User-Agent telemetry
            .httpBasic(AbstractHttpConfigurer::disable);

        return http.build();
    }
}