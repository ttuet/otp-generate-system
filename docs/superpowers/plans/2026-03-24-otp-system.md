# OTP Authentication System Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build an OTP authentication system with request/verify flows using Spring Boot, PostgreSQL, and Redis.

**Architecture:** Layered architecture (controller → service → repository). PostgreSQL stores customer data and audit logs. Redis stores OTP sessions, rate-limit counters, and locks. Mock SMS provider logs OTP for development.

**Tech Stack:** Spring Boot 3.2.x, Java 17+, Maven, PostgreSQL, Redis, BCrypt, Testcontainers

---

## File Structure

```
src/main/java/com/example/otp/
├── OtpApplication.java                    # Spring Boot entry point
├── config/
│   └── RedisConfig.java                   # RedisTemplate bean configuration
├── constant/
│   ├── RedisKeys.java                     # Redis key prefixes
│   └── OtpPolicy.java                     # TTL and limit constants
├── model/
│   ├── entity/
│   │   ├── Customer.java                  # JPA entity for customers
│   │   └── OtpAuditLog.java               # JPA entity for audit log
│   ├── dto/
│   │   ├── OtpRequestDto.java             # Request OTP input
│   │   ├── OtpVerifyDto.java              # Verify OTP input
│   │   └── OtpResponseDto.java            # API response
│   ├── OtpSession.java                    # Redis session model
│   └── OtpStatus.java                     # Enum: PENDING, VERIFIED, FAILED, EXPIRED
├── exception/
│   ├── TooManyRequestsException.java      # Rate limit exceeded
│   ├── OtpLockedException.java            # Doc locked after failures
│   ├── OtpInvalidException.java           # Invalid/expired OTP
│   └── GlobalExceptionHandler.java        # @ControllerAdvice
├── repository/
│   ├── CustomerRepository.java            # JPA repository
│   ├── OtpAuditLogRepository.java         # JPA repository
│   └── OtpRedisRepository.java            # Redis operations
├── service/
│   ├── CustomerService.java               # Customer lookup
│   ├── RateLimitService.java              # Rate limit + lock logic
│   ├── SmsService.java                    # Mock SMS (logs OTP)
│   └── OtpService.java                    # Main request/verify flows
└── controller/
    └── OtpController.java                 # REST endpoints

src/main/resources/
└── application.yml                        # Configuration

src/test/java/com/example/otp/
├── service/
│   ├── OtpServiceTest.java                # Unit tests for OtpService
│   └── RateLimitServiceTest.java          # Unit tests for RateLimitService
└── integration/
    └── OtpIntegrationTest.java            # Full flow with Testcontainers
```

---

## Task 1: Project Setup

**Files:**
- Create: `pom.xml`
- Create: `src/main/resources/application.yml`
- Create: `src/main/java/com/example/otp/OtpApplication.java`

- [ ] **Step 1: Create pom.xml**

```xml
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0
         https://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>

    <parent>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-parent</artifactId>
        <version>3.2.3</version>
        <relativePath/>
    </parent>

    <groupId>com.example</groupId>
    <artifactId>otp-redis-system</artifactId>
    <version>0.0.1-SNAPSHOT</version>
    <name>otp-redis-system</name>
    <description>OTP Authentication System</description>

    <properties>
        <java.version>17</java.version>
    </properties>

    <dependencies>
        <!-- Spring Boot Starters -->
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-web</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-data-jpa</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-data-redis</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-validation</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.security</groupId>
            <artifactId>spring-security-crypto</artifactId>
        </dependency>

        <!-- PostgreSQL -->
        <dependency>
            <groupId>org.postgresql</groupId>
            <artifactId>postgresql</artifactId>
            <scope>runtime</scope>
        </dependency>

        <!-- Lombok -->
        <dependency>
            <groupId>org.projectlombok</groupId>
            <artifactId>lombok</artifactId>
            <optional>true</optional>
        </dependency>

        <!-- Testing -->
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-test</artifactId>
            <scope>test</scope>
        </dependency>
        <dependency>
            <groupId>org.testcontainers</groupId>
            <artifactId>junit-jupiter</artifactId>
            <scope>test</scope>
        </dependency>
        <dependency>
            <groupId>org.testcontainers</groupId>
            <artifactId>postgresql</artifactId>
            <scope>test</scope>
        </dependency>
        <dependency>
            <groupId>com.redis</groupId>
            <artifactId>testcontainers-redis</artifactId>
            <version>2.2.2</version>
            <scope>test</scope>
        </dependency>
    </dependencies>

    <dependencyManagement>
        <dependencies>
            <dependency>
                <groupId>org.testcontainers</groupId>
                <artifactId>testcontainers-bom</artifactId>
                <version>1.19.6</version>
                <type>pom</type>
                <scope>import</scope>
            </dependency>
        </dependencies>
    </dependencyManagement>

    <build>
        <plugins>
            <plugin>
                <groupId>org.springframework.boot</groupId>
                <artifactId>spring-boot-maven-plugin</artifactId>
                <configuration>
                    <excludes>
                        <exclude>
                            <groupId>org.projectlombok</groupId>
                            <artifactId>lombok</artifactId>
                        </exclude>
                    </excludes>
                </configuration>
            </plugin>
        </plugins>
    </build>
</project>
```

- [ ] **Step 2: Create application.yml**

```yaml
spring:
  application:
    name: otp-redis-system

  datasource:
    url: jdbc:postgresql://localhost:5432/otp_db
    username: postgres
    password: postgres
    driver-class-name: org.postgresql.Driver

  jpa:
    hibernate:
      ddl-auto: update
    show-sql: true
    properties:
      hibernate:
        format_sql: true

  data:
    redis:
      host: localhost
      port: 6379

logging:
  level:
    com.example.otp: DEBUG
```

- [ ] **Step 3: Create OtpApplication.java**

```java
package com.example.otp;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class OtpApplication {
    public static void main(String[] args) {
        SpringApplication.run(OtpApplication.class, args);
    }
}
```

- [ ] **Step 4: Create directory structure**

Run:
```bash
mkdir -p src/main/java/com/example/otp/{config,constant,model/{entity,dto},exception,repository,service,controller}
mkdir -p src/main/resources
mkdir -p src/test/java/com/example/otp/{service,integration}
```

- [ ] **Step 5: Verify project compiles**

Run: `./mvnw compile`
Expected: BUILD SUCCESS

- [ ] **Step 6: Commit**

```bash
git add .
git commit -m "feat: initialize Spring Boot project with dependencies"
```

---

## Task 2: Constants

**Files:**
- Create: `src/main/java/com/example/otp/constant/RedisKeys.java`
- Create: `src/main/java/com/example/otp/constant/OtpPolicy.java`

- [ ] **Step 1: Create RedisKeys.java**

```java
package com.example.otp.constant;

public final class RedisKeys {

    private RedisKeys() {}

    public static final String OTP_REQ = "otp:req:";
    public static final String OTP_ACTIVE_DOC = "otp:active:doc:";
    public static final String RL_REQ_DOC = "rl:otp:req:doc:";
    public static final String RL_REQ_PHONE = "rl:otp:req:phone:";
    public static final String RL_REQ_IP = "rl:otp:req:ip:";
    public static final String OTP_LOCK_DOC = "otp:lock:doc:";
}
```

- [ ] **Step 2: Create OtpPolicy.java**

```java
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
```

- [ ] **Step 3: Verify compilation**

Run: `./mvnw compile`
Expected: BUILD SUCCESS

- [ ] **Step 4: Commit**

```bash
git add src/main/java/com/example/otp/constant/
git commit -m "feat: add Redis keys and OTP policy constants"
```

---

## Task 3: Models - Entities

**Files:**
- Create: `src/main/java/com/example/otp/model/OtpStatus.java`
- Create: `src/main/java/com/example/otp/model/entity/Customer.java`
- Create: `src/main/java/com/example/otp/model/entity/OtpAuditLog.java`

- [ ] **Step 1: Create OtpStatus.java**

```java
package com.example.otp.model;

public enum OtpStatus {
    REQUESTED,
    PENDING,
    VERIFIED,
    FAILED,
    EXPIRED
}
```

- [ ] **Step 2: Create Customer.java**

```java
package com.example.otp.model.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import java.time.Instant;

@Entity
@Table(name = "customers", indexes = {
    @Index(name = "idx_customer_doc_id", columnList = "docId", unique = true)
})
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class Customer {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "doc_id", nullable = false, unique = true)
    private String docId;

    @Column(nullable = false)
    private String phone;

    private String name;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;
}
```

- [ ] **Step 3: Create OtpAuditLog.java**

```java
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
```

- [ ] **Step 4: Verify compilation**

Run: `./mvnw compile`
Expected: BUILD SUCCESS

- [ ] **Step 5: Commit**

```bash
git add src/main/java/com/example/otp/model/
git commit -m "feat: add Customer and OtpAuditLog JPA entities"
```

---

## Task 4: Models - DTOs and OtpSession

**Files:**
- Create: `src/main/java/com/example/otp/model/dto/OtpRequestDto.java`
- Create: `src/main/java/com/example/otp/model/dto/OtpVerifyDto.java`
- Create: `src/main/java/com/example/otp/model/dto/OtpResponseDto.java`
- Create: `src/main/java/com/example/otp/model/OtpSession.java`

- [ ] **Step 1: Create OtpRequestDto.java**

```java
package com.example.otp.model.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class OtpRequestDto {

    @NotBlank(message = "docId is required")
    private String docId;
}
```

- [ ] **Step 2: Create OtpVerifyDto.java**

```java
package com.example.otp.model.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class OtpVerifyDto {

    @NotBlank(message = "docId is required")
    private String docId;

    @NotBlank(message = "otpRequestId is required")
    private String otpRequestId;

    @NotBlank(message = "otp is required")
    @Pattern(regexp = "^\\d{6}$", message = "OTP must be 6 digits")
    private String otp;
}
```

- [ ] **Step 3: Create OtpResponseDto.java**

```java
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
```

- [ ] **Step 4: Create OtpSession.java**

```java
package com.example.otp.model;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class OtpSession {

    private String otpRequestId;
    private String docId;
    private String phone;
    private String phoneMasked;
    private String otpHash;
    private int attempts;
    private int maxAttempts;
    private OtpStatus status;
    private Instant createdAt;
    private Instant expiresAt;
    private String ip;
    private String channel;

    public Map<String, String> toMap() {
        Map<String, String> map = new HashMap<>();
        map.put("otpRequestId", otpRequestId);
        map.put("docId", docId);
        map.put("phone", phone);
        map.put("phoneMasked", phoneMasked);
        map.put("otpHash", otpHash);
        map.put("attempts", String.valueOf(attempts));
        map.put("maxAttempts", String.valueOf(maxAttempts));
        map.put("status", status.name());
        map.put("createdAt", createdAt.toString());
        map.put("expiresAt", expiresAt.toString());
        map.put("ip", ip);
        map.put("channel", channel);
        return map;
    }

    public static OtpSession fromMap(Map<Object, Object> map) {
        if (map == null || map.isEmpty()) {
            return null;
        }
        return OtpSession.builder()
                .otpRequestId((String) map.get("otpRequestId"))
                .docId((String) map.get("docId"))
                .phone((String) map.get("phone"))
                .phoneMasked((String) map.get("phoneMasked"))
                .otpHash((String) map.get("otpHash"))
                .attempts(Integer.parseInt((String) map.get("attempts")))
                .maxAttempts(Integer.parseInt((String) map.get("maxAttempts")))
                .status(OtpStatus.valueOf((String) map.get("status")))
                .createdAt(Instant.parse((String) map.get("createdAt")))
                .expiresAt(Instant.parse((String) map.get("expiresAt")))
                .ip((String) map.get("ip"))
                .channel((String) map.get("channel"))
                .build();
    }
}
```

- [ ] **Step 5: Verify compilation**

Run: `./mvnw compile`
Expected: BUILD SUCCESS

- [ ] **Step 6: Commit**

```bash
git add src/main/java/com/example/otp/model/
git commit -m "feat: add DTOs and OtpSession model"
```

---

## Task 5: Exceptions and GlobalExceptionHandler

**Files:**
- Create: `src/main/java/com/example/otp/exception/TooManyRequestsException.java`
- Create: `src/main/java/com/example/otp/exception/OtpLockedException.java`
- Create: `src/main/java/com/example/otp/exception/OtpInvalidException.java`
- Create: `src/main/java/com/example/otp/exception/GlobalExceptionHandler.java`

- [ ] **Step 1: Create TooManyRequestsException.java**

```java
package com.example.otp.exception;

public class TooManyRequestsException extends RuntimeException {

    public TooManyRequestsException(String message) {
        super(message);
    }
}
```

- [ ] **Step 2: Create OtpLockedException.java**

```java
package com.example.otp.exception;

public class OtpLockedException extends RuntimeException {

    public OtpLockedException(String message) {
        super(message);
    }
}
```

- [ ] **Step 3: Create OtpInvalidException.java**

```java
package com.example.otp.exception;

public class OtpInvalidException extends RuntimeException {

    public OtpInvalidException(String message) {
        super(message);
    }
}
```

- [ ] **Step 4: Create GlobalExceptionHandler.java**

```java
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
```

- [ ] **Step 5: Verify compilation**

Run: `./mvnw compile`
Expected: BUILD SUCCESS

- [ ] **Step 6: Commit**

```bash
git add src/main/java/com/example/otp/exception/
git commit -m "feat: add custom exceptions and global exception handler"
```

---

## Task 6: Redis Configuration

**Files:**
- Create: `src/main/java/com/example/otp/config/RedisConfig.java`

- [ ] **Step 1: Create RedisConfig.java**

```java
package com.example.otp.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.StringRedisSerializer;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class RedisConfig {

    @Bean
    public RedisTemplate<String, String> redisTemplate(RedisConnectionFactory connectionFactory) {
        RedisTemplate<String, String> template = new RedisTemplate<>();
        template.setConnectionFactory(connectionFactory);
        template.setKeySerializer(new StringRedisSerializer());
        template.setValueSerializer(new StringRedisSerializer());
        template.setHashKeySerializer(new StringRedisSerializer());
        template.setHashValueSerializer(new StringRedisSerializer());
        template.afterPropertiesSet();
        return template;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
```

- [ ] **Step 2: Verify compilation**

Run: `./mvnw compile`
Expected: BUILD SUCCESS

- [ ] **Step 3: Commit**

```bash
git add src/main/java/com/example/otp/config/
git commit -m "feat: add Redis and BCrypt configuration"
```

---

## Task 7: JPA Repositories

**Files:**
- Create: `src/main/java/com/example/otp/repository/CustomerRepository.java`
- Create: `src/main/java/com/example/otp/repository/OtpAuditLogRepository.java`

- [ ] **Step 1: Create CustomerRepository.java**

```java
package com.example.otp.repository;

import com.example.otp.model.entity.Customer;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface CustomerRepository extends JpaRepository<Customer, Long> {

    Optional<Customer> findByDocId(String docId);
}
```

- [ ] **Step 2: Create OtpAuditLogRepository.java**

```java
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
```

- [ ] **Step 3: Verify compilation**

Run: `./mvnw compile`
Expected: BUILD SUCCESS

- [ ] **Step 4: Commit**

```bash
git add src/main/java/com/example/otp/repository/
git commit -m "feat: add JPA repositories for Customer and OtpAuditLog"
```

---

## Task 8: OtpRedisRepository

**Files:**
- Create: `src/main/java/com/example/otp/repository/OtpRedisRepository.java`

- [ ] **Step 1: Create OtpRedisRepository.java**

```java
package com.example.otp.repository;

import com.example.otp.constant.OtpPolicy;
import com.example.otp.constant.RedisKeys;
import com.example.otp.model.OtpSession;
import lombok.RequiredArgsConstructor;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.stereotype.Repository;

import java.time.Duration;
import java.util.Map;
import java.util.Optional;

@Repository
@RequiredArgsConstructor
public class OtpRedisRepository {

    private final RedisTemplate<String, String> redisTemplate;

    public void saveOtpSession(OtpSession session) {
        String key = RedisKeys.OTP_REQ + session.getOtpRequestId();
        redisTemplate.opsForHash().putAll(key, session.toMap());
        redisTemplate.expire(key, OtpPolicy.OTP_TTL);
    }

    public Optional<OtpSession> findOtpSession(String otpRequestId) {
        String key = RedisKeys.OTP_REQ + otpRequestId;
        Map<Object, Object> entries = redisTemplate.opsForHash().entries(key);
        if (entries.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(OtpSession.fromMap(entries));
    }

    public void deleteOtpSession(String otpRequestId) {
        String key = RedisKeys.OTP_REQ + otpRequestId;
        redisTemplate.delete(key);
    }

    public void setActiveOtp(String docId, String otpRequestId) {
        String key = RedisKeys.OTP_ACTIVE_DOC + docId;
        redisTemplate.opsForValue().set(key, otpRequestId, OtpPolicy.OTP_TTL);
    }

    public Optional<String> getActiveOtp(String docId) {
        String key = RedisKeys.OTP_ACTIVE_DOC + docId;
        String value = redisTemplate.opsForValue().get(key);
        return Optional.ofNullable(value);
    }

    public void deleteActiveOtp(String docId) {
        String key = RedisKeys.OTP_ACTIVE_DOC + docId;
        redisTemplate.delete(key);
    }

    public long incrementRateLimit(String key, Duration ttl) {
        Long count = redisTemplate.opsForValue().increment(key);
        if (count != null && count == 1) {
            redisTemplate.expire(key, ttl);
        }
        return count != null ? count : 0;
    }

    public boolean isLocked(String docId) {
        String key = RedisKeys.OTP_LOCK_DOC + docId;
        return Boolean.TRUE.equals(redisTemplate.hasKey(key));
    }

    public void setLock(String docId) {
        String key = RedisKeys.OTP_LOCK_DOC + docId;
        redisTemplate.opsForValue().set(key, "1", OtpPolicy.LOCK_TTL);
    }

    public long incrementAttempts(String otpRequestId) {
        String key = RedisKeys.OTP_REQ + otpRequestId;
        Long attempts = redisTemplate.opsForHash().increment(key, "attempts", 1);
        return attempts != null ? attempts : 0;
    }

    public void updateSessionStatus(String otpRequestId, String status) {
        String key = RedisKeys.OTP_REQ + otpRequestId;
        redisTemplate.opsForHash().put(key, "status", status);
    }
}
```

- [ ] **Step 2: Verify compilation**

Run: `./mvnw compile`
Expected: BUILD SUCCESS

- [ ] **Step 3: Commit**

```bash
git add src/main/java/com/example/otp/repository/OtpRedisRepository.java
git commit -m "feat: add OtpRedisRepository for Redis operations"
```

---

## Task 9: CustomerService

**Files:**
- Create: `src/main/java/com/example/otp/service/CustomerService.java`

- [ ] **Step 1: Create CustomerService.java**

```java
package com.example.otp.service;

import com.example.otp.model.entity.Customer;
import com.example.otp.repository.CustomerRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.Optional;

@Service
@RequiredArgsConstructor
public class CustomerService {

    private final CustomerRepository customerRepository;

    public Optional<Customer> findByDocId(String docId) {
        return customerRepository.findByDocId(docId);
    }

    public String maskPhone(String phone) {
        if (phone == null || phone.length() < 4) {
            return "****";
        }
        int visibleDigits = 4;
        int maskLength = phone.length() - visibleDigits;
        return "*".repeat(maskLength) + phone.substring(maskLength);
    }
}
```

- [ ] **Step 2: Verify compilation**

Run: `./mvnw compile`
Expected: BUILD SUCCESS

- [ ] **Step 3: Commit**

```bash
git add src/main/java/com/example/otp/service/CustomerService.java
git commit -m "feat: add CustomerService for customer lookup"
```

---

## Task 10: RateLimitService

**Files:**
- Create: `src/main/java/com/example/otp/service/RateLimitService.java`

- [ ] **Step 1: Create RateLimitService.java**

```java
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
```

- [ ] **Step 2: Verify compilation**

Run: `./mvnw compile`
Expected: BUILD SUCCESS

- [ ] **Step 3: Commit**

```bash
git add src/main/java/com/example/otp/service/RateLimitService.java
git commit -m "feat: add RateLimitService for rate limiting and locking"
```

---

## Task 11: SmsService (Mock)

**Files:**
- Create: `src/main/java/com/example/otp/service/SmsService.java`

- [ ] **Step 1: Create SmsService.java**

```java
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
```

- [ ] **Step 2: Verify compilation**

Run: `./mvnw compile`
Expected: BUILD SUCCESS

- [ ] **Step 3: Commit**

```bash
git add src/main/java/com/example/otp/service/SmsService.java
git commit -m "feat: add mock SmsService that logs OTP"
```

---

## Task 12: OtpService - Request OTP

**Files:**
- Create: `src/main/java/com/example/otp/service/OtpService.java`

- [ ] **Step 1: Create OtpService.java with requestOtp method**

```java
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
```

- [ ] **Step 2: Verify compilation**

Run: `./mvnw compile`
Expected: BUILD SUCCESS

- [ ] **Step 3: Commit**

```bash
git add src/main/java/com/example/otp/service/OtpService.java
git commit -m "feat: add OtpService with request and verify flows"
```

---

## Task 13: OtpController

**Files:**
- Create: `src/main/java/com/example/otp/controller/OtpController.java`

- [ ] **Step 1: Create OtpController.java**

```java
package com.example.otp.controller;

import com.example.otp.model.dto.OtpRequestDto;
import com.example.otp.model.dto.OtpResponseDto;
import com.example.otp.model.dto.OtpVerifyDto;
import com.example.otp.service.OtpService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@Slf4j
@RestController
@RequestMapping("/api/v1/otp")
@RequiredArgsConstructor
public class OtpController {

    private final OtpService otpService;

    @PostMapping("/request")
    public ResponseEntity<OtpResponseDto> requestOtp(
            @Valid @RequestBody OtpRequestDto request,
            HttpServletRequest httpRequest) {

        String clientIp = getClientIp(httpRequest);
        log.debug("OTP request from IP: {}", clientIp);

        OtpResponseDto response = otpService.requestOtp(request, clientIp);
        return ResponseEntity.ok(response);
    }

    @PostMapping("/verify")
    public ResponseEntity<OtpResponseDto> verifyOtp(
            @Valid @RequestBody OtpVerifyDto request) {

        OtpResponseDto response = otpService.verifyOtp(request);
        return ResponseEntity.ok(response);
    }

    private String getClientIp(HttpServletRequest request) {
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isEmpty()) {
            return xForwardedFor.split(",")[0].trim();
        }
        String xRealIp = request.getHeader("X-Real-IP");
        if (xRealIp != null && !xRealIp.isEmpty()) {
            return xRealIp;
        }
        return request.getRemoteAddr();
    }
}
```

- [ ] **Step 2: Verify compilation**

Run: `./mvnw compile`
Expected: BUILD SUCCESS

- [ ] **Step 3: Commit**

```bash
git add src/main/java/com/example/otp/controller/OtpController.java
git commit -m "feat: add OtpController with request and verify endpoints"
```

---

## Task 14: Unit Tests - RateLimitServiceTest

**Files:**
- Create: `src/test/java/com/example/otp/service/RateLimitServiceTest.java`

- [ ] **Step 1: Create RateLimitServiceTest.java**

```java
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
```

- [ ] **Step 2: Run tests**

Run: `./mvnw test -Dtest=RateLimitServiceTest`
Expected: All tests pass

- [ ] **Step 3: Commit**

```bash
git add src/test/java/com/example/otp/service/RateLimitServiceTest.java
git commit -m "test: add unit tests for RateLimitService"
```

---

## Task 15: Unit Tests - OtpServiceTest

**Files:**
- Create: `src/test/java/com/example/otp/service/OtpServiceTest.java`

- [ ] **Step 1: Create OtpServiceTest.java**

```java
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
        when(otpRedisRepository.getActiveOtp("DOC123")).thenReturn(Optional.of("old-otp-id"));
        when(otpAuditLogRepository.save(any())).thenAnswer(i -> i.getArgument(0));

        otpService.requestOtp(new OtpRequestDto("DOC123"), "192.168.1.1");

        verify(otpRedisRepository).deleteOtpSession("old-otp-id");
        verify(otpRedisRepository).deleteActiveOtp("DOC123");
    }

    @Test
    void verifyOtp_whenSessionNotFound_shouldThrowException() {
        when(otpRedisRepository.findOtpSession("req-123")).thenReturn(Optional.empty());

        OtpVerifyDto request = new OtpVerifyDto("DOC123", "req-123", "123456");

        assertThrows(OtpInvalidException.class, () -> otpService.verifyOtp(request));
    }

    @Test
    void verifyOtp_whenDocIdMismatch_shouldThrowException() {
        OtpSession session = OtpSession.builder()
                .otpRequestId("req-123")
                .docId("DOC999")
                .status(OtpStatus.PENDING)
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
        when(otpRedisRepository.findOtpSession("req-123")).thenReturn(Optional.of(session));

        OtpVerifyDto request = new OtpVerifyDto("DOC123", "req-123", "123456");

        assertThrows(OtpInvalidException.class, () -> otpService.verifyOtp(request));
    }

    @Test
    void verifyOtp_whenExpired_shouldThrowException() {
        OtpSession session = OtpSession.builder()
                .otpRequestId("req-123")
                .docId("DOC123")
                .status(OtpStatus.PENDING)
                .expiresAt(Instant.now().minusSeconds(60))
                .build();
        when(otpRedisRepository.findOtpSession("req-123")).thenReturn(Optional.of(session));
        when(otpAuditLogRepository.findByOtpRequestId(any())).thenReturn(Optional.empty());

        OtpVerifyDto request = new OtpVerifyDto("DOC123", "req-123", "123456");

        assertThrows(OtpInvalidException.class, () -> otpService.verifyOtp(request));
    }

    @Test
    void verifyOtp_whenCorrectOtp_shouldReturnSuccess() {
        String otp = "123456";
        String otpHash = passwordEncoder.encode(otp);

        OtpSession session = OtpSession.builder()
                .otpRequestId("req-123")
                .docId("DOC123")
                .otpHash(otpHash)
                .status(OtpStatus.PENDING)
                .attempts(0)
                .maxAttempts(5)
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
        when(otpRedisRepository.findOtpSession("req-123")).thenReturn(Optional.of(session));
        when(otpAuditLogRepository.findByOtpRequestId(any())).thenReturn(Optional.empty());

        OtpVerifyDto request = new OtpVerifyDto("DOC123", "req-123", otp);

        OtpResponseDto response = otpService.verifyOtp(request);

        assertTrue(response.isSuccess());
        verify(otpRedisRepository).deleteOtpSession("req-123");
        verify(otpRedisRepository).deleteActiveOtp("DOC123");
    }

    @Test
    void verifyOtp_whenIncorrectOtp_shouldReturnFailure() {
        String correctOtp = "123456";
        String wrongOtp = "654321";
        String otpHash = passwordEncoder.encode(correctOtp);

        OtpSession session = OtpSession.builder()
                .otpRequestId("req-123")
                .docId("DOC123")
                .otpHash(otpHash)
                .status(OtpStatus.PENDING)
                .attempts(0)
                .maxAttempts(5)
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
        when(otpRedisRepository.findOtpSession("req-123")).thenReturn(Optional.of(session));
        when(otpRedisRepository.incrementAttempts("req-123")).thenReturn(1L);

        OtpVerifyDto request = new OtpVerifyDto("DOC123", "req-123", wrongOtp);

        OtpResponseDto response = otpService.verifyOtp(request);

        assertFalse(response.isSuccess());
        verify(otpRedisRepository).incrementAttempts("req-123");
    }

    @Test
    void verifyOtp_whenMaxAttemptsReached_shouldLockDocId() {
        String correctOtp = "123456";
        String wrongOtp = "654321";
        String otpHash = passwordEncoder.encode(correctOtp);

        OtpSession session = OtpSession.builder()
                .otpRequestId("req-123")
                .docId("DOC123")
                .otpHash(otpHash)
                .status(OtpStatus.PENDING)
                .attempts(4)
                .maxAttempts(5)
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
        when(otpRedisRepository.findOtpSession("req-123")).thenReturn(Optional.of(session));
        when(otpRedisRepository.incrementAttempts("req-123")).thenReturn(5L);
        when(otpAuditLogRepository.findByOtpRequestId(any())).thenReturn(Optional.empty());

        OtpVerifyDto request = new OtpVerifyDto("DOC123", "req-123", wrongOtp);

        OtpResponseDto response = otpService.verifyOtp(request);

        assertFalse(response.isSuccess());
        verify(rateLimitService).lockDocId("DOC123");
        verify(otpRedisRepository).deleteOtpSession("req-123");
    }
}
```

- [ ] **Step 2: Run tests**

Run: `./mvnw test -Dtest=OtpServiceTest`
Expected: All tests pass

- [ ] **Step 3: Commit**

```bash
git add src/test/java/com/example/otp/service/OtpServiceTest.java
git commit -m "test: add unit tests for OtpService"
```

---

## Task 16: Integration Tests

**Files:**
- Create: `src/test/java/com/example/otp/integration/OtpIntegrationTest.java`
- Create: `src/test/resources/application-test.yml`

- [ ] **Step 1: Create application-test.yml**

```yaml
spring:
  jpa:
    hibernate:
      ddl-auto: create-drop
    show-sql: true

logging:
  level:
    com.example.otp: DEBUG
```

- [ ] **Step 2: Create OtpIntegrationTest.java**

```java
package com.example.otp.integration;

import com.example.otp.model.dto.OtpRequestDto;
import com.example.otp.model.dto.OtpResponseDto;
import com.example.otp.model.dto.OtpVerifyDto;
import com.example.otp.model.entity.Customer;
import com.example.otp.repository.CustomerRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers
@ActiveProfiles("test")
class OtpIntegrationTest {

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>(
            DockerImageName.parse("postgres:15-alpine"))
            .withDatabaseName("otp_test")
            .withUsername("test")
            .withPassword("test");

    @Container
    static GenericContainer<?> redis = new GenericContainer<>(
            DockerImageName.parse("redis:7-alpine"))
            .withExposedPorts(6379);

    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("spring.data.redis.host", redis::getHost);
        registry.add("spring.data.redis.port", () -> redis.getMappedPort(6379));
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private CustomerRepository customerRepository;

    @Autowired
    private RedisTemplate<String, String> redisTemplate;

    @BeforeEach
    void setUp() {
        customerRepository.deleteAll();
        clearRedis();

        customerRepository.save(Customer.builder()
                .docId("A123456789")
                .phone("+84901234567")
                .name("Test Customer")
                .build());
    }

    private void clearRedis() {
        Set<String> keys = redisTemplate.keys("*");
        if (keys != null && !keys.isEmpty()) {
            redisTemplate.delete(keys);
        }
    }

    @Test
    void requestOtp_withValidDocId_shouldReturnSuccess() throws Exception {
        OtpRequestDto request = new OtpRequestDto("A123456789");

        mockMvc.perform(post("/api/v1/otp/request")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.otpRequestId").isNotEmpty())
                .andExpect(jsonPath("$.message").isNotEmpty());
    }

    @Test
    void requestOtp_withInvalidDocId_shouldStillReturnSuccess() throws Exception {
        OtpRequestDto request = new OtpRequestDto("INVALID_DOC");

        mockMvc.perform(post("/api/v1/otp/request")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));
    }

    @Test
    void verifyOtp_withInvalidOtpRequestId_shouldReturnError() throws Exception {
        OtpVerifyDto request = new OtpVerifyDto("A123456789", "invalid-id", "123456");

        mockMvc.perform(post("/api/v1/otp/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.success").value(false));
    }

    @Test
    void fullOtpFlow_requestAndVerify_shouldWork() throws Exception {
        // Step 1: Request OTP
        OtpRequestDto requestDto = new OtpRequestDto("A123456789");

        MvcResult requestResult = mockMvc.perform(post("/api/v1/otp/request")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(requestDto)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andReturn();

        OtpResponseDto requestResponse = objectMapper.readValue(
                requestResult.getResponse().getContentAsString(), OtpResponseDto.class);
        String otpRequestId = requestResponse.getOtpRequestId();

        assertNotNull(otpRequestId);

        // Step 2: Verify with wrong OTP (should fail)
        OtpVerifyDto wrongVerifyDto = new OtpVerifyDto("A123456789", otpRequestId, "000000");

        mockMvc.perform(post("/api/v1/otp/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(wrongVerifyDto)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(false));
    }

    @Test
    void rateLimiting_shouldBlockAfterExceedingLimit() throws Exception {
        OtpRequestDto request = new OtpRequestDto("A123456789");

        // Make 3 requests (should succeed)
        for (int i = 0; i < 3; i++) {
            mockMvc.perform(post("/api/v1/otp/request")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(request)))
                    .andExpect(status().isOk());
        }

        // 4th request should be rate limited
        mockMvc.perform(post("/api/v1/otp/request")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isTooManyRequests());
    }
}
```

- [ ] **Step 3: Run integration tests**

Run: `./mvnw test -Dtest=OtpIntegrationTest`
Expected: All tests pass (requires Docker running)

- [ ] **Step 4: Commit**

```bash
git add src/test/
git commit -m "test: add integration tests with Testcontainers"
```

---

## Task 17: Final Verification

- [ ] **Step 1: Run all tests**

Run: `./mvnw test`
Expected: All tests pass

- [ ] **Step 2: Build the project**

Run: `./mvnw clean package -DskipTests`
Expected: BUILD SUCCESS

- [ ] **Step 3: Verify JAR is created**

Run: `ls -la target/*.jar`
Expected: `otp-redis-system-0.0.1-SNAPSHOT.jar`

- [ ] **Step 4: Final commit**

```bash
git add .
git commit -m "feat: complete OTP authentication system implementation"
```

---

## Summary

| Task | Description | Files |
|------|-------------|-------|
| 1 | Project Setup | pom.xml, application.yml, OtpApplication.java |
| 2 | Constants | RedisKeys.java, OtpPolicy.java |
| 3 | Entities | Customer.java, OtpAuditLog.java, OtpStatus.java |
| 4 | DTOs & Models | OtpRequestDto, OtpVerifyDto, OtpResponseDto, OtpSession |
| 5 | Exceptions | TooManyRequestsException, OtpLockedException, OtpInvalidException, GlobalExceptionHandler |
| 6 | Config | RedisConfig.java |
| 7 | JPA Repositories | CustomerRepository, OtpAuditLogRepository |
| 8 | Redis Repository | OtpRedisRepository.java |
| 9 | Customer Service | CustomerService.java |
| 10 | Rate Limit Service | RateLimitService.java |
| 11 | SMS Service | SmsService.java |
| 12 | OTP Service | OtpService.java |
| 13 | Controller | OtpController.java |
| 14 | Unit Tests | RateLimitServiceTest.java |
| 15 | Unit Tests | OtpServiceTest.java |
| 16 | Integration Tests | OtpIntegrationTest.java |
| 17 | Final Verification | Build and run all tests |
