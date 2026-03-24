package com.example.otp.model;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class OtpSession {

    private String otpRequestId;
    private String docId;
    private String phone;
    private String phoneMasked;
    private String otpHash;
    private int attempts;
    private int maxAttempts;
    private OtpStatus status;
    private Instant createdAt;
    private Instant expiresAt;
    private String ip;
    private String channel;

    public Map<String, String> toMap() {
        Map<String, String> map = new HashMap<>();
        map.put("otpRequestId", otpRequestId);
        map.put("docId", docId);
        map.put("phone", phone);
        map.put("phoneMasked", phoneMasked);
        map.put("otpHash", otpHash);
        map.put("attempts", String.valueOf(attempts));
        map.put("maxAttempts", String.valueOf(maxAttempts));
        map.put("status", status.name());
        map.put("createdAt", createdAt.toString());
        map.put("expiresAt", expiresAt.toString());
        map.put("ip", ip);
        map.put("channel", channel);
        return map;
    }

    public static OtpSession fromMap(Map<Object, Object> map) {
        if (map == null || map.isEmpty()) {
            return null;
        }
        return OtpSession.builder()
                .otpRequestId((String) map.get("otpRequestId"))
                .docId((String) map.get("docId"))
                .phone((String) map.get("phone"))
                .phoneMasked((String) map.get("phoneMasked"))
                .otpHash((String) map.get("otpHash"))
                .attempts(Integer.parseInt((String) map.get("attempts")))
                .maxAttempts(Integer.parseInt((String) map.get("maxAttempts")))
                .status(OtpStatus.valueOf((String) map.get("status")))
                .createdAt(Instant.parse((String) map.get("createdAt")))
                .expiresAt(Instant.parse((String) map.get("expiresAt")))
                .ip((String) map.get("ip"))
                .channel((String) map.get("channel"))
                .build();
    }
}
