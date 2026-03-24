package com.example.otp.service;

import com.example.otp.constant.OtpPolicy;
import com.example.otp.exception.OtpLockedException;
import com.example.otp.exception.TooManyRequestsException;
import com.example.otp.repository.OtpRedisRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RateLimitServiceTest {

    @Mock
    private OtpRedisRepository otpRedisRepository;

    private RateLimitService rateLimitService;

    @BeforeEach
    void setUp() {
        rateLimitService = new RateLimitService(otpRedisRepository);
    }

    @Test
    void checkLock_whenNotLocked_shouldPass() {
        when(otpRedisRepository.isLocked("DOC123")).thenReturn(false);

        assertDoesNotThrow(() -> rateLimitService.checkLock("DOC123"));
    }

    @Test
    void checkLock_whenLocked_shouldThrowException() {
        when(otpRedisRepository.isLocked("DOC123")).thenReturn(true);

        assertThrows(OtpLockedException.class, () -> rateLimitService.checkLock("DOC123"));
    }

    @Test
    void checkRateLimits_whenUnderLimit_shouldPass() {
        when(otpRedisRepository.incrementRateLimit(anyString(), any())).thenReturn(1L);

        assertDoesNotThrow(() ->
            rateLimitService.checkRateLimits("DOC123", "+84901234567", "192.168.1.1"));
    }

    @Test
    void checkRateLimits_whenDocIdLimitExceeded_shouldThrowException() {
        when(otpRedisRepository.incrementRateLimit(contains("doc:"), any()))
                .thenReturn((long) OtpPolicy.MAX_REQ_PER_DOC + 1);

        assertThrows(TooManyRequestsException.class, () ->
            rateLimitService.checkRateLimits("DOC123", "+84901234567", "192.168.1.1"));
    }

    @Test
    void checkRateLimits_whenPhoneLimitExceeded_shouldThrowException() {
        when(otpRedisRepository.incrementRateLimit(contains("doc:"), any())).thenReturn(1L);
        when(otpRedisRepository.incrementRateLimit(contains("phone:"), any()))
                .thenReturn((long) OtpPolicy.MAX_REQ_PER_PHONE + 1);

        assertThrows(TooManyRequestsException.class, () ->
            rateLimitService.checkRateLimits("DOC123", "+84901234567", "192.168.1.1"));
    }

    @Test
    void checkRateLimits_whenIpLimitExceeded_shouldThrowException() {
        when(otpRedisRepository.incrementRateLimit(contains("doc:"), any())).thenReturn(1L);
        when(otpRedisRepository.incrementRateLimit(contains("phone:"), any())).thenReturn(1L);
        when(otpRedisRepository.incrementRateLimit(contains("ip:"), any()))
                .thenReturn((long) OtpPolicy.MAX_REQ_PER_IP + 1);

        assertThrows(TooManyRequestsException.class, () ->
            rateLimitService.checkRateLimits("DOC123", "+84901234567", "192.168.1.1"));
    }

    @Test
    void lockDocId_shouldCallRepository() {
        rateLimitService.lockDocId("DOC123");

        verify(otpRedisRepository).setLock("DOC123");
    }
}
