package com.example.otp.repository;

import com.example.otp.constant.OtpPolicy;
import com.example.otp.constant.RedisKeys;
import com.example.otp.model.OtpSession;
import lombok.RequiredArgsConstructor;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.stereotype.Repository;

import java.time.Duration;
import java.util.Map;
import java.util.Optional;

@Repository
@RequiredArgsConstructor
public class OtpRedisRepository {

    private final RedisTemplate<String, String> redisTemplate;

    public void saveOtpSession(OtpSession session) {
        String key = RedisKeys.OTP_REQ + session.getOtpRequestId();
        redisTemplate.opsForHash().putAll(key, session.toMap());
        redisTemplate.expire(key, OtpPolicy.OTP_TTL);
    }

    public Optional<OtpSession> findOtpSession(String otpRequestId) {
        String key = RedisKeys.OTP_REQ + otpRequestId;
        Map<Object, Object> entries = redisTemplate.opsForHash().entries(key);
        if (entries.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(OtpSession.fromMap(entries));
    }

    public void deleteOtpSession(String otpRequestId) {
        String key = RedisKeys.OTP_REQ + otpRequestId;
        redisTemplate.delete(key);
    }

    public void setActiveOtp(String docId, String otpRequestId) {
        String key = RedisKeys.OTP_ACTIVE_DOC + docId;
        redisTemplate.opsForValue().set(key, otpRequestId, OtpPolicy.OTP_TTL);
    }

    public Optional<String> getActiveOtp(String docId) {
        String key = RedisKeys.OTP_ACTIVE_DOC + docId;
        String value = redisTemplate.opsForValue().get(key);
        return Optional.ofNullable(value);
    }

    public void deleteActiveOtp(String docId) {
        String key = RedisKeys.OTP_ACTIVE_DOC + docId;
        redisTemplate.delete(key);
    }

    public long incrementRateLimit(String key, Duration ttl) {
        Long count = redisTemplate.opsForValue().increment(key);
        if (count != null && count == 1) {
            redisTemplate.expire(key, ttl);
        }
        return count != null ? count : 0;
    }

    public boolean isLocked(String docId) {
        String key = RedisKeys.OTP_LOCK_DOC + docId;
        return Boolean.TRUE.equals(redisTemplate.hasKey(key));
    }

    public void setLock(String docId) {
        String key = RedisKeys.OTP_LOCK_DOC + docId;
        redisTemplate.opsForValue().set(key, "1", OtpPolicy.LOCK_TTL);
    }

    public long incrementAttempts(String otpRequestId) {
        String key = RedisKeys.OTP_REQ + otpRequestId;
        Long attempts = redisTemplate.opsForHash().increment(key, "attempts", 1);
        return attempts != null ? attempts : 0;
    }

    public void updateSessionStatus(String otpRequestId, String status) {
        String key = RedisKeys.OTP_REQ + otpRequestId;
        redisTemplate.opsForHash().put(key, "status", status);
    }
}
