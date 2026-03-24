package com.example.otp.service;

import com.example.otp.constant.OtpPolicy;
import com.example.otp.exception.OtpInvalidException;
import com.example.otp.model.OtpSession;
import com.example.otp.model.OtpStatus;
import com.example.otp.model.dto.OtpRequestDto;
import com.example.otp.model.dto.OtpResponseDto;
import com.example.otp.model.dto.OtpVerifyDto;
import com.example.otp.model.entity.Customer;
import com.example.otp.model.entity.OtpAuditLog;
import com.example.otp.repository.OtpAuditLogRepository;
import com.example.otp.repository.OtpRedisRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class OtpServiceTest {

    private static final String TEST_OTP_REQUEST_ID = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";
    private static final String OLD_OTP_REQUEST_ID = "11111111-2222-4333-8444-555555555555";

    @Mock
    private CustomerService customerService;
    @Mock
    private RateLimitService rateLimitService;
    @Mock
    private SmsService smsService;
    @Mock
    private OtpRedisRepository otpRedisRepository;
    @Mock
    private OtpAuditLogRepository otpAuditLogRepository;

    private PasswordEncoder passwordEncoder;
    private OtpService otpService;

    @BeforeEach
    void setUp() {
        passwordEncoder = new BCryptPasswordEncoder();
        otpService = new OtpService(
                customerService, rateLimitService, smsService,
                otpRedisRepository, otpAuditLogRepository, passwordEncoder);
    }

    @Test
    void requestOtp_whenCustomerNotFound_shouldReturnGenericSuccess() {
        when(customerService.findByDocId("DOC123")).thenReturn(Optional.empty());

        OtpResponseDto response = otpService.requestOtp(new OtpRequestDto("DOC123"), "192.168.1.1");

        assertTrue(response.isSuccess());
        assertNotNull(response.getOtpRequestId());
        verify(smsService, never()).sendOtp(anyString(), anyString());
    }

    @Test
    void requestOtp_whenCustomerFound_shouldSendOtpAndSaveSession() {
        Customer customer = Customer.builder()
                .docId("DOC123")
                .phone("+84901234567")
                .build();
        when(customerService.findByDocId("DOC123")).thenReturn(Optional.of(customer));
        when(customerService.maskPhone("+84901234567")).thenReturn("*******4567");
        when(otpRedisRepository.getActiveOtp("DOC123")).thenReturn(Optional.empty());
        when(otpAuditLogRepository.save(any())).thenAnswer(i -> i.getArgument(0));

        OtpResponseDto response = otpService.requestOtp(new OtpRequestDto("DOC123"), "192.168.1.1");

        assertTrue(response.isSuccess());
        assertNotNull(response.getOtpRequestId());

        verify(rateLimitService).checkLock("DOC123");
        verify(rateLimitService).checkRateLimits("DOC123", "+84901234567", "192.168.1.1");
        verify(smsService).sendOtp(eq("+84901234567"), anyString());
        verify(otpRedisRepository).saveOtpSession(any(OtpSession.class));
        verify(otpRedisRepository).setActiveOtp(eq("DOC123"), anyString());
        verify(otpAuditLogRepository).save(any(OtpAuditLog.class));
    }

    @Test
    void requestOtp_whenPreviousOtpExists_shouldInvalidatePrevious() {
        Customer customer = Customer.builder()
                .docId("DOC123")
                .phone("+84901234567")
                .build();
        when(customerService.findByDocId("DOC123")).thenReturn(Optional.of(customer));
        when(customerService.maskPhone("+84901234567")).thenReturn("*******4567");
        when(otpRedisRepository.getActiveOtp("DOC123")).thenReturn(Optional.of(OLD_OTP_REQUEST_ID));
        when(otpAuditLogRepository.save(any())).thenAnswer(i -> i.getArgument(0));

        otpService.requestOtp(new OtpRequestDto("DOC123"), "192.168.1.1");

        verify(otpRedisRepository).deleteOtpSession(OLD_OTP_REQUEST_ID);
        verify(otpRedisRepository).deleteActiveOtp("DOC123");
    }

    @Test
    void verifyOtp_whenSessionNotFound_shouldThrowException() {
        when(otpRedisRepository.findOtpSession(TEST_OTP_REQUEST_ID)).thenReturn(Optional.empty());

        OtpVerifyDto request = new OtpVerifyDto("DOC123", TEST_OTP_REQUEST_ID, "123456");

        assertThrows(OtpInvalidException.class, () -> otpService.verifyOtp(request));
    }

    @Test
    void verifyOtp_whenDocIdMismatch_shouldThrowException() {
        OtpSession session = OtpSession.builder()
                .otpRequestId(TEST_OTP_REQUEST_ID)
                .docId("DOC999")
                .status(OtpStatus.PENDING)
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
        when(otpRedisRepository.findOtpSession(TEST_OTP_REQUEST_ID)).thenReturn(Optional.of(session));

        OtpVerifyDto request = new OtpVerifyDto("DOC123", TEST_OTP_REQUEST_ID, "123456");

        assertThrows(OtpInvalidException.class, () -> otpService.verifyOtp(request));
    }

    @Test
    void verifyOtp_whenExpired_shouldThrowException() {
        OtpSession session = OtpSession.builder()
                .otpRequestId(TEST_OTP_REQUEST_ID)
                .docId("DOC123")
                .status(OtpStatus.PENDING)
                .expiresAt(Instant.now().minusSeconds(60))
                .build();
        when(otpRedisRepository.findOtpSession(TEST_OTP_REQUEST_ID)).thenReturn(Optional.of(session));
        when(otpAuditLogRepository.findByOtpRequestId(any())).thenReturn(Optional.empty());

        OtpVerifyDto request = new OtpVerifyDto("DOC123", TEST_OTP_REQUEST_ID, "123456");

        assertThrows(OtpInvalidException.class, () -> otpService.verifyOtp(request));
    }

    @Test
    void verifyOtp_whenCorrectOtp_shouldReturnSuccess() {
        String otp = "123456";
        String otpHash = passwordEncoder.encode(otp);

        OtpSession session = OtpSession.builder()
                .otpRequestId(TEST_OTP_REQUEST_ID)
                .docId("DOC123")
                .otpHash(otpHash)
                .status(OtpStatus.PENDING)
                .attempts(0)
                .maxAttempts(5)
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
        when(otpRedisRepository.findOtpSession(TEST_OTP_REQUEST_ID)).thenReturn(Optional.of(session));
        when(otpAuditLogRepository.findByOtpRequestId(any())).thenReturn(Optional.empty());

        OtpVerifyDto request = new OtpVerifyDto("DOC123", TEST_OTP_REQUEST_ID, otp);

        OtpResponseDto response = otpService.verifyOtp(request);

        assertTrue(response.isSuccess());
        verify(otpRedisRepository).deleteOtpSession(TEST_OTP_REQUEST_ID);
        verify(otpRedisRepository).deleteActiveOtp("DOC123");
    }

    @Test
    void verifyOtp_whenIncorrectOtp_shouldReturnFailure() {
        String correctOtp = "123456";
        String wrongOtp = "654321";
        String otpHash = passwordEncoder.encode(correctOtp);

        OtpSession session = OtpSession.builder()
                .otpRequestId(TEST_OTP_REQUEST_ID)
                .docId("DOC123")
                .otpHash(otpHash)
                .status(OtpStatus.PENDING)
                .attempts(0)
                .maxAttempts(5)
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
        when(otpRedisRepository.findOtpSession(TEST_OTP_REQUEST_ID)).thenReturn(Optional.of(session));
        when(otpRedisRepository.incrementAttempts(TEST_OTP_REQUEST_ID)).thenReturn(1L);

        OtpVerifyDto request = new OtpVerifyDto("DOC123", TEST_OTP_REQUEST_ID, wrongOtp);

        OtpResponseDto response = otpService.verifyOtp(request);

        assertFalse(response.isSuccess());
        verify(otpRedisRepository).incrementAttempts(TEST_OTP_REQUEST_ID);
    }

    @Test
    void verifyOtp_whenMaxAttemptsReached_shouldLockDocId() {
        String correctOtp = "123456";
        String wrongOtp = "654321";
        String otpHash = passwordEncoder.encode(correctOtp);

        OtpSession session = OtpSession.builder()
                .otpRequestId(TEST_OTP_REQUEST_ID)
                .docId("DOC123")
                .otpHash(otpHash)
                .status(OtpStatus.PENDING)
                .attempts(4)
                .maxAttempts(5)
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
        when(otpRedisRepository.findOtpSession(TEST_OTP_REQUEST_ID)).thenReturn(Optional.of(session));
        when(otpRedisRepository.incrementAttempts(TEST_OTP_REQUEST_ID)).thenReturn(5L);
        when(otpAuditLogRepository.findByOtpRequestId(any())).thenReturn(Optional.empty());

        OtpVerifyDto request = new OtpVerifyDto("DOC123", TEST_OTP_REQUEST_ID, wrongOtp);

        OtpResponseDto response = otpService.verifyOtp(request);

        assertFalse(response.isSuccess());
        verify(rateLimitService).lockDocId("DOC123");
        verify(otpRedisRepository).deleteOtpSession(TEST_OTP_REQUEST_ID);
    }
}
