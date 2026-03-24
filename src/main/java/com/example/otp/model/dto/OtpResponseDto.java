package com.example.otp.model.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@JsonInclude(JsonInclude.Include.NON_NULL)
public class OtpResponseDto {

    private boolean success;
    private String otpRequestId;
    private String message;

    public static OtpResponseDto success(String otpRequestId, String message) {
        return OtpResponseDto.builder()
                .success(true)
                .otpRequestId(otpRequestId)
                .message(message)
                .build();
    }

    public static OtpResponseDto success(String message) {
        return OtpResponseDto.builder()
                .success(true)
                .message(message)
                .build();
    }

    public static OtpResponseDto failure(String message) {
        return OtpResponseDto.builder()
                .success(false)
                .message(message)
                .build();
    }
}
