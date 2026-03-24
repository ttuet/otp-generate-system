package com.example.otp.constant;

import java.time.Duration;

public final class OtpPolicy {

    private OtpPolicy() {}

    public static final Duration OTP_TTL = Duration.ofMinutes(5);
    public static final Duration RATE_LIMIT_WINDOW = Duration.ofMinutes(15);
    public static final Duration LOCK_TTL = Duration.ofMinutes(15);

    public static final int MAX_VERIFY_ATTEMPTS = 5;
    public static final int MAX_REQ_PER_DOC = 3;
    public static final int MAX_REQ_PER_PHONE = 3;
    public static final int MAX_REQ_PER_IP = 10;

    public static final int OTP_LENGTH = 6;
}
