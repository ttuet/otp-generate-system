package com.example.otp.repository;

import com.example.otp.model.entity.OtpAuditLog;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
public interface OtpAuditLogRepository extends JpaRepository<OtpAuditLog, Long> {

    Optional<OtpAuditLog> findByOtpRequestId(UUID otpRequestId);
}
