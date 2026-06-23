package com.re.bai04.controller;

import com.re.bai04.dto.JwtResponse;
import com.re.bai04.dto.LoginRequest;
import com.re.bai04.dto.TokenRefreshRequest;
import com.re.bai04.entity.RefreshToken;
import com.re.bai04.security.JwtUtils;
import com.re.bai04.security.UserPrincipal;
import com.re.bai04.service.RefreshTokenService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.WebUtils;

@RestController
@RequestMapping("/api/auth")
public class AuthController {
    @Autowired
    AuthenticationManager authenticationManager;

    @Autowired
    JwtUtils jwtUtils;

    @Autowired
    RefreshTokenService refreshTokenService;
    
    @Value("${app.security.jwt.refresh-token-expiration-ms}")
    private int refreshTokenDurationMs;

    private String getClientIp(HttpServletRequest request) {
        String remoteAddr = request.getHeader("X-FORWARDED-FOR");
        if (remoteAddr == null || "".equals(remoteAddr)) {
            remoteAddr = request.getRemoteAddr();
        }
        return remoteAddr;
    }

    @PostMapping("/login")
    public ResponseEntity<?> authenticateUser(@RequestBody LoginRequest loginRequest, HttpServletRequest request, HttpServletResponse response) {

        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(loginRequest.getUsername(), loginRequest.getPassword()));

        SecurityContextHolder.getContext().setAuthentication(authentication);
        UserPrincipal userDetails = (UserPrincipal) authentication.getPrincipal();

        String jwt = jwtUtils.generateAccessToken(userDetails.getUsername());

        // Context: Lấy IP và FP từ request
        String ipAddress = getClientIp(request);
        String deviceFingerprint = loginRequest.getDeviceFingerprint() != null ? loginRequest.getDeviceFingerprint() : "unknown-device";

        RefreshToken refreshToken = refreshTokenService.createRefreshToken(userDetails.getId(), ipAddress, deviceFingerprint);

        // Lưu Refresh Token vào HTTP-Only Cookie
        Cookie cookie = new Cookie("refreshToken", refreshToken.getToken());
        cookie.setHttpOnly(true);
        cookie.setSecure(true); // Yêu cầu HTTPS
        // SameSite = Strict ở mức config Header hoặc Servlet/Spring (trong code nay đơn giản set attributes:
        cookie.setAttribute("SameSite", "Strict");
        cookie.setPath("/api/auth/refresh");
        cookie.setMaxAge(refreshTokenDurationMs / 1000); // ms to sec
        response.addCookie(cookie);

        return ResponseEntity.ok(new JwtResponse(jwt, userDetails.getUsername()));
    }

    @PostMapping("/refresh")
    public ResponseEntity<?> refreshtoken(@RequestBody TokenRefreshRequest requestBody, HttpServletRequest request, HttpServletResponse response) {
        Cookie cookie = WebUtils.getCookie(request, "refreshToken");
        if (cookie == null || cookie.getValue() == null) {
            return ResponseEntity.badRequest().body("Refresh Token is empty!");
        }
        String refreshTokenStr = cookie.getValue();
        
        String ipAddress = getClientIp(request);
        String deviceFingerprint = requestBody.getDeviceFingerprint() != null ? requestBody.getDeviceFingerprint() : "unknown-device";

        try {
            RefreshToken newRefreshToken = refreshTokenService.rotateRefreshToken(refreshTokenStr, ipAddress, deviceFingerprint);
            
            // Generate new Access Token
            String jwt = jwtUtils.generateAccessToken(newRefreshToken.getUser().getUsername());
            
            // Cập nhật lại HTTP-Only Cookie
            Cookie newCookie = new Cookie("refreshToken", newRefreshToken.getToken());
            newCookie.setHttpOnly(true);
            newCookie.setSecure(true);
            newCookie.setAttribute("SameSite", "Strict");
            newCookie.setPath("/api/auth/refresh");
            newCookie.setMaxAge(refreshTokenDurationMs / 1000);
            response.addCookie(newCookie);

            return ResponseEntity.ok(new JwtResponse(jwt, newRefreshToken.getUser().getUsername()));
        } catch (Exception e) {
            return ResponseEntity.badRequest().body("Error: " + e.getMessage());
        }
    }
}
