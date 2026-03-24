package com.example.otp.service;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

@Slf4j
@Service
public class SmsService {

    public void sendOtp(String phone, String otp) {
        // Mock implementation - logs OTP for development
        log.info("========================================");
        log.info("MOCK SMS to {}: Your OTP is {}", phone, otp);
        log.info("========================================");
    }
}
