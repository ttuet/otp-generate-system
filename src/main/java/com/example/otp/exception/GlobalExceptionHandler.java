package com.example.otp.exception;

import com.example.otp.model.dto.OtpResponseDto;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.stream.Collectors;

@Slf4j
@RestControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(TooManyRequestsException.class)
    public ResponseEntity<OtpResponseDto> handleTooManyRequests(TooManyRequestsException ex) {
        log.warn("Rate limit exceeded: {}", ex.getMessage());
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .body(OtpResponseDto.failure("Too many requests. Please try again later."));
    }

    @ExceptionHandler(OtpLockedException.class)
    public ResponseEntity<OtpResponseDto> handleOtpLocked(OtpLockedException ex) {
        log.warn("Account locked: {}", ex.getMessage());
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .body(OtpResponseDto.failure("Too many failed attempts. Please try again later."));
    }

    @ExceptionHandler(OtpInvalidException.class)
    public ResponseEntity<OtpResponseDto> handleOtpInvalid(OtpInvalidException ex) {
        log.debug("Invalid OTP: {}", ex.getMessage());
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(OtpResponseDto.failure("Invalid or expired OTP."));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<OtpResponseDto> handleValidation(MethodArgumentNotValidException ex) {
        String errors = ex.getBindingResult().getFieldErrors().stream()
                .map(FieldError::getDefaultMessage)
                .collect(Collectors.joining(", "));
        log.debug("Validation error: {}", errors);
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(OtpResponseDto.failure(errors));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<OtpResponseDto> handleGeneric(Exception ex) {
        log.error("Unexpected error", ex);
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(OtpResponseDto.failure("An error occurred. Please try again."));
    }
}
