package com.loganalytics.config;

import com.loganalytics.model.AppUser;
import com.loganalytics.repository.AppUserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class DataInitializer implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(DataInitializer.class);

    private final AppUserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public DataInitializer(AppUserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public void run(String... args) {
        // Seed default demo accounts on startup (BCrypt-hashed)
        seedUser("admin", "admin123", "admin@loganalytics.local", "ADMIN");
        seedUser("alice", "password123", "alice@loganalytics.local", "USER");
        seedUser("bob", "pass456", "bob@loganalytics.local", "USER");
        seedUser("charlie", "charlie789", "charlie@loganalytics.local", "USER");
    }

    private void seedUser(String username, String rawPassword, String email, String role) {
        if (!userRepository.existsByUsername(username)) {
            String hashedPassword = passwordEncoder.encode(rawPassword);
            userRepository.save(new AppUser(username, hashedPassword, email, role));
            log.info("Seeded default {} account: {}", role, username);
        }
    }
}