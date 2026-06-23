package com.re.bai04.service;

import com.re.bai04.entity.RefreshToken;
import com.re.bai04.entity.User;
import com.re.bai04.repository.RefreshTokenRepository;
import com.re.bai04.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@Service
public class RefreshTokenService {

    @Value("${app.security.jwt.refresh-token-expiration-ms}")
    private Long refreshTokenDurationMs;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private UserRepository userRepository;

    public RefreshToken createRefreshToken(Long userId, String ipAddress, String deviceFingerprint) {
        User user = userRepository.findById(userId).orElseThrow(() -> new RuntimeException("User not found"));
        
        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setUser(user);
        refreshToken.setExpiryDate(Instant.now().plusMillis(refreshTokenDurationMs));
        refreshToken.setToken(UUID.randomUUID().toString());
        refreshToken.setIpAddress(ipAddress);
        refreshToken.setDeviceFingerprint(deviceFingerprint);
        refreshToken.setRevoked(false);
        
        return refreshTokenRepository.save(refreshToken);
    }

    @Transactional
    public RefreshToken rotateRefreshToken(String requestRefreshToken, String ipAddress, String deviceFingerprint) {
        Optional<RefreshToken> tokenOpt = refreshTokenRepository.findByToken(requestRefreshToken);

        if (tokenOpt.isEmpty()) {
            throw new RuntimeException("Refresh token is not in database!");
        }

        RefreshToken refreshToken = tokenOpt.get();

        // 1. Kiểm tra Reuse Detection
        if (refreshToken.isRevoked() || refreshToken.getReplacedByToken() != null) {
            // Phát hiện dùng lại token cũ! Hacker hoặc bị lỗi. Cần thu hồi tât cả tokens của User.
            System.err.println("Cảnh báo: Phát hiện Refresh Token bị dùng lại! Kích hoạt xoá toàn bộ phiên của User " + refreshToken.getUser().getUsername());
            refreshTokenRepository.revokeAllUserTokens(refreshToken.getUser());
            throw new RuntimeException("Refresh token was compromised. All sessions have been revoked. Please login again.");
        }

        // 2. Kiểm tra Expiry Date
        if (refreshToken.getExpiryDate().compareTo(Instant.now()) < 0) {
            refreshToken.setRevoked(true);
            refreshTokenRepository.save(refreshToken);
            throw new RuntimeException("Refresh token was expired. Please make a new signin request");
        }

        // 3. Kiểm tra Context Binding (IP / DeviceFingerprint)
        if (!ipAddress.equals(refreshToken.getIpAddress()) || !deviceFingerprint.equals(refreshToken.getDeviceFingerprint())) {
            // Có thay đổi môi trường.
            System.err.println("Cảnh báo: Phát hiện request từ IP/Device khác! Yêu cầu login lại (Hoặc MFA).");
            refreshToken.setRevoked(true);
            refreshTokenRepository.save(refreshToken);
            throw new RuntimeException("Environment changed. Please login again for security reasons.");
        }

        // 4. Token Rotation: Tạo token mới, vô hiệu hoá token cũ
        RefreshToken newRefreshToken = createRefreshToken(refreshToken.getUser().getId(), ipAddress, deviceFingerprint);
        
        refreshToken.setRevoked(true);
        refreshToken.setReplacedByToken(newRefreshToken.getToken());
        refreshTokenRepository.save(refreshToken);

        return newRefreshToken;
    }
}
