package com.loganalytics.repository;

import com.loganalytics.model.AppUser;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface AppUserRepository extends JpaRepository<AppUser, Long> {

    Optional<AppUser> findByUsername(String username); // Returns Optional to safely handle missing users

    boolean existsByUsername(String username); // Fast SELECT 1 check during registration

    boolean existsByEmail(String email);
}