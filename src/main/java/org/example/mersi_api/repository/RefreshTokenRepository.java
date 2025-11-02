package org.example.mersi_api.repository;

import org.example.mersi_api.model.RefreshToken;
import org.example.mersi_api.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, UUID> {
    Optional<RefreshToken> findByTokenHash(String tokenHash);
    Optional<RefreshToken> findByUserId(UUID userId);
    void deleteAllByUser(User user);
}