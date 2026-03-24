# OTP Authentication System Design

## Overview

An OTP authentication system for small/medium applications using Spring Boot 3.2.x, PostgreSQL, and Redis.

**Stack:**
- Spring Boot 3.2.x (Java 17+)
- Maven
- PostgreSQL (customer data, audit logs)
- Redis (OTP sessions, rate limits, locks)
- Mock SMS provider (logs OTP for development)

**Architecture:** Layered (controller → service → repository)

**Testing:** Unit tests (Mockito) + Integration tests (Testcontainers)

---

## Project Structure

```
otp-redis-system/
├── pom.xml
├── src/main/java/com/example/otp/
│   ├── OtpApplication.java
│   ├── config/
│   │   ├── RedisConfig.java
│   │   └── SecurityConfig.java
│   ├── controller/
│   │   └── OtpController.java
│   ├── service/
│   │   ├── OtpService.java
│   │   ├── CustomerService.java
│   │   ├── RateLimitService.java
│   │   └── SmsService.java
│   ├── repository/
│   │   ├── CustomerRepository.java
│   │   ├── OtpAuditLogRepository.java
│   │   └── OtpRedisRepository.java
│   ├── model/
│   │   ├── entity/
│   │   │   ├── Customer.java
│   │   │   └── OtpAuditLog.java
│   │   ├── dto/
│   │   │   ├── OtpRequestDto.java
│   │   │   ├── OtpVerifyDto.java
│   │   │   └── OtpResponseDto.java
│   │   └── OtpSession.java
│   ├── constant/
│   │   ├── RedisKeys.java
│   │   └── OtpPolicy.java
│   └── exception/
│       ├── TooManyRequestsException.java
│       ├── OtpLockedException.java
│       ├── OtpInvalidException.java
│       └── GlobalExceptionHandler.java
├── src/main/resources/
│   └── application.yml
└── src/test/java/com/example/otp/
    ├── integration/
    │   └── OtpIntegrationTest.java
    └── service/
        └── OtpServiceTest.java
```

---

## Database Schema

Schema managed by Spring JPA `ddl-auto=update`.

### Customer

| Column | Type | Constraints |
|--------|------|-------------|
| id | Long | PK, auto-generated |
| doc_id | String | Unique, indexed |
| phone | String | Not null |
| name | String | Nullable |
| created_at | Timestamp | Not null |
| updated_at | Timestamp | Not null |

### OTP Audit Log

| Column | Type | Constraints |
|--------|------|-------------|
| id | Long | PK, auto-generated |
| otp_request_id | UUID | Indexed |
| doc_id | String | Indexed |
| phone_masked | String | Not null |
| ip_address | String | Not null |
| status | Enum | REQUESTED, VERIFIED, FAILED, EXPIRED |
| failure_reason | String | Nullable |
| requested_at | Timestamp | Not null |
| verified_at | Timestamp | Nullable |
| channel | String | Not null |

---

## Redis Data Design

### Keys

| Key Pattern | Type | TTL | Purpose |
|-------------|------|-----|---------|
| `otp:req:{otpRequestId}` | Hash | 300s | OTP session data |
| `otp:active:doc:{docId}` | String | 300s | Maps docId → active otpRequestId |
| `rl:otp:req:doc:{docId}` | String | 900s | Rate limit counter by docId |
| `rl:otp:req:phone:{phone}` | String | 900s | Rate limit counter by phone |
| `rl:otp:req:ip:{ip}` | String | 900s | Rate limit counter by IP |
| `otp:lock:doc:{docId}` | String | 900s | Temporary lock |

### OTP Session Hash Fields

```
docId, phone, phoneMasked, otpHash, attempts, maxAttempts,
status, createdAt, expiresAt, ip, channel
```

### OtpRedisRepository Methods

- `saveOtpSession(OtpSession)` — HSET + EXPIRE
- `findOtpSession(otpRequestId)` — HGETALL
- `deleteOtpSession(otpRequestId)` — DEL
- `setActiveOtp(docId, otpRequestId)` — SET + EXPIRE
- `getActiveOtp(docId)` — GET
- `deleteActiveOtp(docId)` — DEL
- `incrementRateLimit(key)` — INCR + EXPIRE if new
- `isLocked(docId)` — EXISTS
- `setLock(docId)` — SET + EXPIRE
- `incrementAttempts(otpRequestId)` — HINCRBY

---

## API Design

### Request OTP

```
POST /api/v1/otp/request
Content-Type: application/json

Request:
{
  "docId": "A123456789"
}

Response (200):
{
  "success": true,
  "otpRequestId": "6f91d8b0-9f76-4f65-8ab7-30f9b8a24c11",
  "message": "If the account exists, an OTP has been sent to the registered phone number."
}
```

### Verify OTP

```
POST /api/v1/otp/verify
Content-Type: application/json

Request:
{
  "docId": "A123456789",
  "otpRequestId": "6f91d8b0-9f76-4f65-8ab7-30f9b8a24c11",
  "otp": "482193"
}

Response (200 - success):
{
  "success": true,
  "message": "OTP verified successfully."
}

Response (200 - failure):
{
  "success": false,
  "message": "Invalid or expired OTP."
}
```

---

## Service Flows

### Request OTP Flow (OtpService.requestOtp)

1. Validate input
2. Find customer by docId (CustomerService)
3. If not found → return generic success (prevent enumeration)
4. Check lock (RateLimitService)
5. Check rate limits for docId, phone, IP (RateLimitService)
6. Generate otpRequestId (UUID)
7. Generate 6-digit OTP (SecureRandom)
8. Hash OTP with BCrypt
9. Invalidate previous active OTP if exists
10. Save OTP session to Redis
11. Set active OTP mapping
12. Send SMS (MockSmsService logs it)
13. Write audit log (REQUESTED)
14. Return otpRequestId + generic message

### Verify OTP Flow (OtpService.verifyOtp)

1. Validate input
2. Load OTP session by otpRequestId
3. If not found → return invalid/expired
4. Verify docId matches session
5. Check status is PENDING
6. Check attempts < maxAttempts
7. Compare OTP with BCrypt hash
8. If match → delete session, delete active mapping, update audit (VERIFIED), return success
9. If no match → increment attempts, if attempts >= 5 → set lock, delete session, update audit (FAILED)

---

## Rate Limiting Policy

| Limit | Value | Window |
|-------|-------|--------|
| Max requests per docId | 3 | 15 minutes |
| Max requests per phone | 3 | 15 minutes |
| Max requests per IP | 10 | 15 minutes |
| Max verify attempts | 5 | Per OTP session |
| Lock duration | 15 minutes | After 5 failed attempts |

---

## Error Handling

| Exception | HTTP Status | Message |
|-----------|-------------|---------|
| TooManyRequestsException | 429 | "Too many requests. Please try again later." |
| OtpLockedException | 429 | "Too many failed attempts. Please try again later." |
| OtpInvalidException | 400 | "Invalid or expired OTP." |
| ValidationException | 400 | Field-specific validation errors |
| Generic errors | 500 | "An error occurred. Please try again." |

GlobalExceptionHandler returns consistent JSON responses. Security-sensitive errors use generic messages.

---

## Testing Strategy

### Unit Tests (Mockito)

- `OtpServiceTest` — mock dependencies, test business logic
- `RateLimitServiceTest` — mock RedisTemplate
- Edge cases: invalid docId, rate limits, max attempts, BCrypt verification

### Integration Tests (Testcontainers)

- `OtpIntegrationTest` — real PostgreSQL + Redis containers
- Full request/verify flow
- Rate limiting behavior
- Lock behavior after 5 failed attempts

### Test Containers

- `PostgreSQLContainer` for JPA
- `GenericContainer` for Redis

---

## Constants

### RedisKeys

```java
public final class RedisKeys {
    public static final String OTP_REQ = "otp:req:";
    public static final String OTP_ACTIVE_DOC = "otp:active:doc:";
    public static final String RL_REQ_DOC = "rl:otp:req:doc:";
    public static final String RL_REQ_PHONE = "rl:otp:req:phone:";
    public static final String RL_REQ_IP = "rl:otp:req:ip:";
    public static final String OTP_LOCK_DOC = "otp:lock:doc:";
}
```

### OtpPolicy

```java
public final class OtpPolicy {
    public static final Duration OTP_TTL = Duration.ofMinutes(5);
    public static final Duration RATE_LIMIT_WINDOW = Duration.ofMinutes(15);
    public static final Duration LOCK_TTL = Duration.ofMinutes(15);

    public static final int MAX_VERIFY_ATTEMPTS = 5;
    public static final int MAX_REQ_PER_DOC = 3;
    public static final int MAX_REQ_PER_PHONE = 3;
    public static final int MAX_REQ_PER_IP = 10;
}
```

---

## Security Considerations

- OTP hashed with BCrypt before storage (never stored in plaintext)
- Generic success message on request to prevent account enumeration
- Rate limiting by docId, phone, and IP
- Temporary lock after 5 failed verification attempts
- Phone numbers masked in logs and responses
- Only one active OTP per docId (new request invalidates previous)
