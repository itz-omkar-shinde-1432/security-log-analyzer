package com.loganalytics.service;

import com.loganalytics.model.AppUser;
import com.loganalytics.repository.AppUserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Optional;

@Service
@Transactional(readOnly = true)
public class UserService {

    private static final Logger log = LoggerFactory.getLogger(UserService.class);

    private final AppUserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public UserService(AppUserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Transactional
    public AppUser registerUser(String username, String rawPassword, String email) {
        String cleanUsername = username.trim();
        String cleanEmail = email.trim().toLowerCase();

        // Always enforce least-privilege USER role and hash password before saving
        String hashedPassword = passwordEncoder.encode(rawPassword);
        AppUser user = new AppUser(cleanUsername, hashedPassword, cleanEmail, "USER");
        AppUser saved = userRepository.save(user);

        log.info("Registered new account: {}", saved.getUsername());
        return saved;
    }

    public Optional<AppUser> findByUsername(String username) {
        if (username == null || username.isBlank()) {
            return Optional.empty();
        }
        return userRepository.findByUsername(username.trim());
    }

    public boolean usernameExists(String username) {
        return username != null && userRepository.existsByUsername(username.trim());
    }

    public boolean emailExists(String email) {
        return email != null && userRepository.existsByEmail(email.trim().toLowerCase());
    }

    @Transactional // Updates lastLogin timestamp atomically on successful login
    public Optional<AppUser> authenticate(String username, String rawPassword) {
        if (username == null || rawPassword == null || username.isBlank()) {
            return Optional.empty();
        }

        Optional<AppUser> userOpt = userRepository.findByUsername(username.trim());
        if (userOpt.isEmpty()) {
            return Optional.empty();
        }

        AppUser user = userOpt.get();
        if (!Boolean.TRUE.equals(user.getActive())) {
            log.warn("Blocked login attempt for inactive account: {}", user.getUsername());
            return Optional.empty();
        }

        if (passwordEncoder.matches(rawPassword, user.getPassword())) {
            user.setLastLogin(LocalDateTime.now());
            userRepository.save(user);
            return Optional.of(user);
        }

        return Optional.empty();
    }
}