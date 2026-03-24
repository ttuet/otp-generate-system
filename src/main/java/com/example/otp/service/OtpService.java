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
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class OtpService {

    private static final String GENERIC_REQUEST_MESSAGE =
            "If the account exists, an OTP has been sent to the registered phone number.";
    private static final String VERIFY_SUCCESS_MESSAGE = "OTP verified successfully.";
    private static final String VERIFY_FAILURE_MESSAGE = "Invalid or expired OTP.";

    private final CustomerService customerService;
    private final RateLimitService rateLimitService;
    private final SmsService smsService;
    private final OtpRedisRepository otpRedisRepository;
    private final OtpAuditLogRepository otpAuditLogRepository;
    private final PasswordEncoder passwordEncoder;
    private final SecureRandom secureRandom = new SecureRandom();

    @Transactional
    public OtpResponseDto requestOtp(OtpRequestDto request, String clientIp) {
        String docId = request.getDocId();
        log.debug("OTP request for docId: {}", docId);

        // Find customer
        Optional<Customer> customerOpt = customerService.findByDocId(docId);
        if (customerOpt.isEmpty()) {
            log.debug("Customer not found for docId: {}", docId);
            // Return generic success to prevent enumeration
            return OtpResponseDto.success(UUID.randomUUID().toString(), GENERIC_REQUEST_MESSAGE);
        }

        Customer customer = customerOpt.get();
        String phone = customer.getPhone();
        String phoneMasked = customerService.maskPhone(phone);

        // Check lock
        rateLimitService.checkLock(docId);

        // Check rate limits
        rateLimitService.checkRateLimits(docId, phone, clientIp);

        // Generate OTP
        String otpRequestId = UUID.randomUUID().toString();
        String otp = generateOtp();
        String otpHash = passwordEncoder.encode(otp);

        // Invalidate previous active OTP
        invalidatePreviousOtp(docId);

        // Create and save OTP session
        Instant now = Instant.now();
        OtpSession session = OtpSession.builder()
                .otpRequestId(otpRequestId)
                .docId(docId)
                .phone(phone)
                .phoneMasked(phoneMasked)
                .otpHash(otpHash)
                .attempts(0)
                .maxAttempts(OtpPolicy.MAX_VERIFY_ATTEMPTS)
                .status(OtpStatus.PENDING)
                .createdAt(now)
                .expiresAt(now.plus(OtpPolicy.OTP_TTL))
                .ip(clientIp)
                .channel("SMS")
                .build();

        otpRedisRepository.saveOtpSession(session);
        otpRedisRepository.setActiveOtp(docId, otpRequestId);

        // Send SMS
        smsService.sendOtp(phone, otp);

        // Save audit log
        OtpAuditLog auditLog = OtpAuditLog.builder()
                .otpRequestId(UUID.fromString(otpRequestId))
                .docId(docId)
                .phoneMasked(phoneMasked)
                .ipAddress(clientIp)
                .status(OtpStatus.REQUESTED)
                .requestedAt(now)
                .channel("SMS")
                .build();
        otpAuditLogRepository.save(auditLog);

        log.info("OTP requested successfully for docId: {}, otpRequestId: {}", docId, otpRequestId);
        return OtpResponseDto.success(otpRequestId, GENERIC_REQUEST_MESSAGE);
    }

    @Transactional
    public OtpResponseDto verifyOtp(OtpVerifyDto request) {
        String docId = request.getDocId();
        String otpRequestId = request.getOtpRequestId();
        String inputOtp = request.getOtp();

        log.debug("OTP verification for docId: {}, otpRequestId: {}", docId, otpRequestId);

        // Load OTP session
        Optional<OtpSession> sessionOpt = otpRedisRepository.findOtpSession(otpRequestId);
        if (sessionOpt.isEmpty()) {
            log.debug("OTP session not found for otpRequestId: {}", otpRequestId);
            throw new OtpInvalidException("OTP session not found");
        }

        OtpSession session = sessionOpt.get();

        // Verify docId matches
        if (!session.getDocId().equals(docId)) {
            log.warn("DocId mismatch: expected {}, got {}", session.getDocId(), docId);
            throw new OtpInvalidException("DocId mismatch");
        }

        // Check status
        if (session.getStatus() != OtpStatus.PENDING) {
            log.debug("OTP session not pending: {}", session.getStatus());
            throw new OtpInvalidException("OTP already used or expired");
        }

        // Check expiry
        if (Instant.now().isAfter(session.getExpiresAt())) {
            log.debug("OTP expired for otpRequestId: {}", otpRequestId);
            cleanupSession(session, OtpStatus.EXPIRED, "OTP expired");
            throw new OtpInvalidException("OTP expired");
        }

        // Check attempts
        if (session.getAttempts() >= session.getMaxAttempts()) {
            log.warn("Max attempts exceeded for otpRequestId: {}", otpRequestId);
            handleMaxAttemptsExceeded(session);
            throw new OtpInvalidException("Max attempts exceeded");
        }

        // Verify OTP
        if (passwordEncoder.matches(inputOtp, session.getOtpHash())) {
            // Success
            log.info("OTP verified successfully for docId: {}", docId);
            cleanupSession(session, OtpStatus.VERIFIED, null);
            return OtpResponseDto.success(VERIFY_SUCCESS_MESSAGE);
        } else {
            // Failure - increment attempts
            long newAttempts = otpRedisRepository.incrementAttempts(otpRequestId);
            log.debug("OTP mismatch for otpRequestId: {}, attempts: {}", otpRequestId, newAttempts);

            if (newAttempts >= OtpPolicy.MAX_VERIFY_ATTEMPTS) {
                handleMaxAttemptsExceeded(session);
            }

            return OtpResponseDto.failure(VERIFY_FAILURE_MESSAGE);
        }
    }

    private String generateOtp() {
        int otp = secureRandom.nextInt(900000) + 100000; // 100000-999999
        return String.valueOf(otp);
    }

    private void invalidatePreviousOtp(String docId) {
        Optional<String> activeOtpRequestId = otpRedisRepository.getActiveOtp(docId);
        if (activeOtpRequestId.isPresent()) {
            String oldOtpRequestId = activeOtpRequestId.get();
            log.debug("Invalidating previous OTP for docId: {}, old otpRequestId: {}", docId, oldOtpRequestId);
            otpRedisRepository.deleteOtpSession(oldOtpRequestId);
            otpRedisRepository.deleteActiveOtp(docId);
        }
    }

    private void cleanupSession(OtpSession session, OtpStatus status, String failureReason) {
        String otpRequestId = session.getOtpRequestId();
        String docId = session.getDocId();

        // Delete Redis session
        otpRedisRepository.deleteOtpSession(otpRequestId);
        otpRedisRepository.deleteActiveOtp(docId);

        // Update audit log
        Optional<OtpAuditLog> auditOpt = otpAuditLogRepository
                .findByOtpRequestId(UUID.fromString(otpRequestId));
        if (auditOpt.isPresent()) {
            OtpAuditLog audit = auditOpt.get();
            audit.setStatus(status);
            audit.setFailureReason(failureReason);
            if (status == OtpStatus.VERIFIED) {
                audit.setVerifiedAt(Instant.now());
            }
            otpAuditLogRepository.save(audit);
        }
    }

    private void handleMaxAttemptsExceeded(OtpSession session) {
        String docId = session.getDocId();
        log.warn("Locking docId {} due to too many failed attempts", docId);

        rateLimitService.lockDocId(docId);
        cleanupSession(session, OtpStatus.FAILED, "Max attempts exceeded");
    }
}
