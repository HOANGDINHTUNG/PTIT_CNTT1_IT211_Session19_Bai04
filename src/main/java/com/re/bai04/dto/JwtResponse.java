package com.re.bai04.dto;

public class JwtResponse {
    private String accessToken;
    private String username;

    public JwtResponse(String accessToken, String username) {
        this.accessToken = accessToken;
        this.username = username;
    }

    public String getAccessToken() { return accessToken; }
    public void setAccessToken(String accessToken) { this.accessToken = accessToken; }
    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }
}
