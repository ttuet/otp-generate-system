package com.example.otp.service;

import com.example.otp.constant.OtpPolicy;
import com.example.otp.constant.RedisKeys;
import com.example.otp.exception.OtpLockedException;
import com.example.otp.exception.TooManyRequestsException;
import com.example.otp.repository.OtpRedisRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

@Slf4j
@Service
@RequiredArgsConstructor
public class RateLimitService {

    private final OtpRedisRepository otpRedisRepository;

    public void checkLock(String docId) {
        if (otpRedisRepository.isLocked(docId)) {
            log.warn("DocId {} is locked due to too many failed attempts", docId);
            throw new OtpLockedException("Account temporarily locked");
        }
    }

    public void checkRateLimits(String docId, String phone, String ip) {
        checkRateLimit(RedisKeys.RL_REQ_DOC + docId, OtpPolicy.MAX_REQ_PER_DOC, "docId");
        checkRateLimit(RedisKeys.RL_REQ_PHONE + phone, OtpPolicy.MAX_REQ_PER_PHONE, "phone");
        checkRateLimit(RedisKeys.RL_REQ_IP + ip, OtpPolicy.MAX_REQ_PER_IP, "IP");
    }

    private void checkRateLimit(String key, int maxRequests, String limitType) {
        long count = otpRedisRepository.incrementRateLimit(key, OtpPolicy.RATE_LIMIT_WINDOW);
        if (count > maxRequests) {
            log.warn("Rate limit exceeded for {}: {} requests", limitType, count);
            throw new TooManyRequestsException("Rate limit exceeded for " + limitType);
        }
    }

    public void lockDocId(String docId) {
        otpRedisRepository.setLock(docId);
        log.info("Locked docId {} for {} minutes", docId, OtpPolicy.LOCK_TTL.toMinutes());
    }
}
