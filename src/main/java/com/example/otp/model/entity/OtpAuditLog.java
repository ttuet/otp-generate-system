package com.example.otp.model.entity;

import com.example.otp.model.OtpStatus;
import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "otp_audit_log", indexes = {
    @Index(name = "idx_audit_otp_request_id", columnList = "otpRequestId"),
    @Index(name = "idx_audit_doc_id", columnList = "docId")
})
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class OtpAuditLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "otp_request_id", nullable = false)
    private UUID otpRequestId;

    @Column(name = "doc_id", nullable = false)
    private String docId;

    @Column(name = "phone_masked", nullable = false)
    private String phoneMasked;

    @Column(name = "ip_address", nullable = false)
    private String ipAddress;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private OtpStatus status;

    @Column(name = "failure_reason")
    private String failureReason;

    @Column(name = "requested_at", nullable = false)
    private Instant requestedAt;

    @Column(name = "verified_at")
    private Instant verifiedAt;

    @Column(nullable = false)
    private String channel;
}
