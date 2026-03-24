# OTP Authentication System Design (Small/Medium System)

This document is a prompt-ready resource for implementing an OTP authentication flow with the following stack and policies:

- Spring Boot
- PostgreSQL or MySQL
- Redis
- Twilio or AWS SNS
- bcrypt hash for OTP
- 5-minute OTP expiry
- max 5 verify attempts
- rate limit by `docId + IP + phone`
- one active OTP per `docId`
- `otpRequestId` returned from request step and used during verify step

---

## 1. System overview

### Goal

Support these two use cases:

1. `Request OTP`
2. `Verify OTP`

### Main flow

1. Customer enters `docId`
2. Backend finds customer and registered phone number from PostgreSQL/MySQL
3. Backend checks rate limits using Redis
4. Backend generates a 6-digit OTP
5. Backend hashes OTP with bcrypt
6. Backend stores OTP session in Redis with 5-minute TTL
7. Backend sends OTP via Twilio or AWS SNS
8. Backend returns `otpRequestId`
9. Customer submits `docId + otpRequestId + otp`
10. Backend loads OTP session from Redis
11. Backend checks expiry and attempt count
12. Backend verifies bcrypt match
13. Backend marks verification successful or increments failed attempts

---

## 2. Why use `otpRequestId`

Using only `docId` for verification works, but `otpRequestId` is better because it gives:

- unique OTP transaction identity
- safer handling when multiple OTP requests happen close together
- cleaner audit logs
- easier production debugging and traceability
- explicit verification target when multiple browser tabs or devices are involved

### Example

Instead of verifying with:

```json
{
  "docId": "A123456789",
  "otp": "482193"
}
```

verify with:

```json
{
  "docId": "A123456789",
  "otpRequestId": "6f91d8b0-9f76-4f65-8ab7-30f9b8a24c11",
  "otp": "482193"
}
```

This lets the backend load the exact OTP transaction directly, then confirm the `docId` matches.

---

## 3. High-level system design

### Components

#### 3.1 Frontend / Client
- collects `docId`
- collects OTP input
- stores returned `otpRequestId`
- calls `request-otp` and `verify-otp` APIs

#### 3.2 Spring Boot API
- exposes REST endpoints
- orchestrates customer lookup, rate limiting, OTP generation, Redis storage, SMS sending, and verification

#### 3.3 PostgreSQL / MySQL
Stores persistent data such as:
- customer master data
- optional OTP audit log
- optional security event log

#### 3.4 Redis
Stores short-lived operational data such as:
- active OTP session
- active OTP mapping by `docId`
- request rate-limit counters
- temporary lock keys

#### 3.5 SMS Provider (Twilio / AWS SNS)
- delivers OTP SMS to the registered phone number

---

## 4. Redis design deep dive

### 4.1 Why Redis fits OTP well

OTP data is:
- short-lived
- simple to read/write
- naturally expiration-driven
- often updated by counters
- latency-sensitive

Redis is ideal because it provides:
- TTL expiration
- fast key-value access
- atomic increment operations
- automatic cleanup of expired data

---

### 4.2 Redis keys

Recommended key design:

```text
otp:req:{otpRequestId}
otp:active:doc:{docId}
rl:otp:req:doc:{docId}
rl:otp:req:phone:{phone}
rl:otp:req:ip:{ip}
otp:lock:doc:{docId}
```

### Key meanings

#### `otp:req:{otpRequestId}`
Stores the OTP session itself.

Example:

```text
otp:req:6f91d8b0-9f76-4f65-8ab7-30f9b8a24c11
```

#### `otp:active:doc:{docId}`
Maps a customer `docId` to the current active `otpRequestId`.

Example:

```text
otp:active:doc:A123456789
```

Value:

```text
6f91d8b0-9f76-4f65-8ab7-30f9b8a24c11
```

#### `rl:otp:req:doc:{docId}`
Rate-limit counter for OTP requests by `docId`.

#### `rl:otp:req:phone:{phone}`
Rate-limit counter for OTP requests by phone number.

#### `rl:otp:req:ip:{ip}`
Rate-limit counter for OTP requests by client IP.

#### `otp:lock:doc:{docId}`
Temporary block key when verify attempts exceed the allowed maximum.

---

### 4.3 Redis OTP session data

Recommended storage format: Redis Hash.

Example key:

```text
otp:req:6f91d8b0-9f76-4f65-8ab7-30f9b8a24c11
```

Example fields:

```text
docId=A123456789
phone=+84901234567
phoneMasked=*******4567
otpHash=$2a$10$exampleBcryptHash
attempts=0
maxAttempts=5
status=PENDING
createdAt=2026-03-24T10:00:00Z
expiresAt=2026-03-24T10:05:00Z
ip=203.0.113.10
channel=SMS
```

### Why store as Redis Hash
- easy partial updates
- easy increment for `attempts`
- easy field inspection during debugging
- efficient for Spring Boot Redis integration

---

### 4.4 TTL configuration

#### OTP session TTL

```text
300 seconds = 5 minutes
```

Apply to:
- `otp:req:{otpRequestId}`
- `otp:active:doc:{docId}`

#### Rate-limit TTL

```text
900 seconds = 15 minutes
```

Apply to:
- `rl:otp:req:doc:{docId}`
- `rl:otp:req:phone:{phone}`
- `rl:otp:req:ip:{ip}`

#### Lock TTL

```text
900 seconds = 15 minutes
```

Apply to:
- `otp:lock:doc:{docId}`

---

### 4.5 Redis value and TTL summary

| Key Pattern | Purpose | Value Type | TTL |
|---|---|---:|---:|
| `otp:req:{otpRequestId}` | OTP session | Redis Hash | 300 sec |
| `otp:active:doc:{docId}` | Current active OTP request for docId | String | 300 sec |
| `rl:otp:req:doc:{docId}` | Request limit by docId | Integer counter | 900 sec |
| `rl:otp:req:phone:{phone}` | Request limit by phone | Integer counter | 900 sec |
| `rl:otp:req:ip:{ip}` | Request limit by IP | Integer counter | 900 sec |
| `otp:lock:doc:{docId}` | Temporary lock after verify failure threshold | String / Integer | 900 sec |

---

## 5. Rate limit policy

Recommended defaults:

- max 3 OTP requests per 15 minutes per `docId`
- max 3 OTP requests per 15 minutes per `phone`
- max 10 OTP requests per 15 minutes per `IP`
- max 5 verify attempts per OTP session
- lock `docId` for 15 minutes if attempts reach 5

### Atomic counter pattern

Use this Redis pattern:

1. `INCR key`
2. if returned value is `1`, set `EXPIRE key 900`
3. if count exceeds limit, reject request

Example logic:

```java
Long count = redisTemplate.opsForValue().increment(key);
if (count != null && count == 1) {
    redisTemplate.expire(key, Duration.ofMinutes(15));
}
if (count != null && count > limit) {
    throw new TooManyRequestsException("Too many OTP requests");
}
```

---

## 6. One active OTP per docId

Policy:
- only one active OTP is valid for a given `docId`
- when a new OTP is generated, previous OTP is invalidated

### Request-time invalidation flow

1. read `otp:active:doc:{docId}`
2. if present, get old `otpRequestId`
3. delete old `otp:req:{oldOtpRequestId}`
4. delete old `otp:active:doc:{docId}`
5. create new OTP session and new active mapping

This ensures:
- only latest OTP works
- no ambiguity when multiple requests happen

---

## 7. Request OTP API design

### Request

```json
{
  "docId": "A123456789"
}
```

### Response

```json
{
  "success": true,
  "otpRequestId": "6f91d8b0-9f76-4f65-8ab7-30f9b8a24c11",
  "message": "If the account exists, an OTP has been sent to the registered phone number."
}
```

### Important note
Use a generic success message to reduce account enumeration risk.

---

## 8. Verify OTP API design

### Request

```json
{
  "docId": "A123456789",
  "otpRequestId": "6f91d8b0-9f76-4f65-8ab7-30f9b8a24c11",
  "otp": "482193"
}
```

### Success response

```json
{
  "success": true,
  "message": "OTP verified successfully."
}
```

### Failure response

```json
{
  "success": false,
  "message": "Invalid or expired OTP."
}
```

---

## 9. Request OTP flow detail

1. frontend sends `docId`
2. backend loads customer from PostgreSQL/MySQL
3. backend checks `otp:lock:doc:{docId}`
4. backend checks request rate limits by `docId`, `phone`, and `IP`
5. backend generates `otpRequestId`
6. backend generates 6-digit OTP
7. backend hashes OTP with bcrypt
8. backend invalidates previous active OTP for the `docId`
9. backend stores new OTP session in Redis with TTL 300 seconds
10. backend stores `otp:active:doc:{docId} -> otpRequestId`
11. backend sends SMS using Twilio/AWS SNS
12. backend returns generic success message plus `otpRequestId`

---

## 10. Verify OTP flow detail

1. frontend sends `docId + otpRequestId + otp`
2. backend loads `otp:req:{otpRequestId}`
3. if missing, OTP is expired or invalid
4. backend checks `docId` matches stored `docId`
5. backend checks status is `PENDING`
6. backend checks attempts are below `maxAttempts`
7. backend compares input OTP against stored bcrypt hash
8. if match:
   - mark as verified or delete session
   - remove `otp:active:doc:{docId}`
   - return success
9. if not match:
   - increment `attempts`
   - if attempts reach 5, create lock key and reject
   - otherwise return invalid OTP

---

## 11. What should be stored in SQL

Redis should not be the permanent source of record.

Use PostgreSQL/MySQL for:
- `customers`
- optional `otp_audit_log`
- optional security event logs
- optional SMS history

### Suggested audit log fields

- `otp_request_id`
- `doc_id`
- `phone_masked`
- `requested_at`
- `verified_at`
- `status`
- `failure_reason`
- `ip_address`
- `provider_message_id`

---

## 12. PlantUML use case diagram

```plantuml
@startuml
left to right direction

actor Customer
actor "SMS Provider\n(Twilio/AWS SNS)" as SMS

rectangle "OTP Authentication System" {
  usecase "Request OTP" as UC1
  usecase "Verify OTP" as UC2

  usecase "Validate docId" as UC3
  usecase "Find customer phone\nby docId" as UC4
  usecase "Check lock status" as UC5
  usecase "Apply rate limit\n(docId + IP + phone)" as UC6
  usecase "Generate otpRequestId" as UC7
  usecase "Generate OTP" as UC8
  usecase "Hash OTP with bcrypt" as UC9
  usecase "Invalidate previous active OTP" as UC10
  usecase "Store OTP in Redis\n(TTL 5 minutes)" as UC11
  usecase "Return otpRequestId" as UC12
  usecase "Send OTP to phone" as UC13

  usecase "Load OTP by otpRequestId" as UC14
  usecase "Validate docId matches session" as UC15
  usecase "Check OTP expiry" as UC16
  usecase "Check max attempts\n(<= 5)" as UC17
  usecase "Compare OTP with bcrypt hash" as UC18
  usecase "Mark OTP as verified" as UC19
  usecase "Increase failed attempt count" as UC20
  usecase "Lock docId temporarily" as UC21
}

Customer --> UC1
Customer --> UC2

UC1 .> UC3 : <<include>>
UC1 .> UC4 : <<include>>
UC1 .> UC5 : <<include>>
UC1 .> UC6 : <<include>>
UC1 .> UC7 : <<include>>
UC1 .> UC8 : <<include>>
UC1 .> UC9 : <<include>>
UC1 .> UC10 : <<include>>
UC1 .> UC11 : <<include>>
UC1 .> UC12 : <<include>>
UC1 .> UC13 : <<include>>

UC13 --> SMS

UC2 .> UC14 : <<include>>
UC2 .> UC15 : <<include>>
UC2 .> UC16 : <<include>>
UC2 .> UC17 : <<include>>
UC2 .> UC18 : <<include>>
UC2 .> UC19 : <<include>>
UC2 .> UC20 : <<extend>>
UC2 .> UC21 : <<extend>>

@enduml
```

---

## 13. PlantUML sequence diagram — Request OTP

```plantuml
@startuml
actor Customer
participant "Frontend / Client" as FE
participant "Spring Boot API" as API
database "PostgreSQL / MySQL" as DB
participant "Redis" as REDIS
participant "SMS Provider\n(Twilio / AWS SNS)" as SMS

Customer -> FE: Enter docId
FE -> API: POST /auth/request-otp {docId, ip}

API -> DB: Find customer by docId
DB --> API: Customer + phone / not found

alt Customer not found
  API --> FE: Generic success message
else Customer found
  API -> REDIS: Check otp:lock:doc:{docId}
  REDIS --> API: locked / not locked

  alt Locked
    API --> FE: Too many failed attempts
  else Not locked
    API -> REDIS: INCR rl:otp:req:doc:{docId}
    REDIS --> API: count
    API -> REDIS: INCR rl:otp:req:phone:{phone}
    REDIS --> API: count
    API -> REDIS: INCR rl:otp:req:ip:{ip}
    REDIS --> API: count

    alt Rate limit exceeded
      API --> FE: Too many requests
    else Allowed
      API -> API: Generate otpRequestId (UUID)
      API -> API: Generate 6-digit OTP
      API -> API: Hash OTP with bcrypt

      API -> REDIS: GET otp:active:doc:{docId}
      REDIS --> API: old otpRequestId / null

      alt Old active OTP exists
        API -> REDIS: DEL otp:req:{oldOtpRequestId}
        API -> REDIS: DEL otp:active:doc:{docId}
      end

      API -> REDIS: HSET otp:req:{otpRequestId} {...}
      API -> REDIS: EXPIRE otp:req:{otpRequestId} 300
      API -> REDIS: SET otp:active:doc:{docId} {otpRequestId}
      API -> REDIS: EXPIRE otp:active:doc:{docId} 300

      API -> SMS: Send OTP SMS to registered phone
      SMS --> API: accepted / failed

      alt SMS failed
        API --> FE: Unable to send OTP
      else SMS success
        API --> FE: success + otpRequestId + generic message
      end
    end
  end
end
@enduml
```

---

## 14. PlantUML sequence diagram — Verify OTP

```plantuml
@startuml
actor Customer
participant "Frontend / Client" as FE
participant "Spring Boot API" as API
participant "Redis" as REDIS

Customer -> FE: Enter docId + otpRequestId + OTP
FE -> API: POST /auth/verify-otp {docId, otpRequestId, otp}

API -> REDIS: HGETALL otp:req:{otpRequestId}
REDIS --> API: OTP session / not found

alt OTP session not found
  API --> FE: Invalid or expired OTP
else OTP session found
  API -> API: Check docId matches session

  alt docId mismatch
    API --> FE: Invalid or expired OTP
  else docId matched
    API -> API: Check status == PENDING
    API -> API: Check expiry / TTL
    API -> API: Check attempts < 5

    alt Expired or invalid status
      API -> REDIS: DEL otp:req:{otpRequestId}
      API -> REDIS: DEL otp:active:doc:{docId}
      API --> FE: Invalid or expired OTP
    else Attempts exceeded
      API --> FE: Too many failed attempts
    else Valid session
      API -> API: Compare input OTP with bcrypt hash

      alt OTP matched
        API -> REDIS: DEL otp:req:{otpRequestId}
        API -> REDIS: DEL otp:active:doc:{docId}
        API --> FE: OTP verified successfully
      else OTP not matched
        API -> REDIS: HINCRBY otp:req:{otpRequestId} attempts 1
        REDIS --> API: updated attempts

        alt updated attempts >= 5
          API -> REDIS: SET otp:lock:doc:{docId} 1
          API -> REDIS: EXPIRE otp:lock:doc:{docId} 900
          API -> REDIS: DEL otp:req:{otpRequestId}
          API -> REDIS: DEL otp:active:doc:{docId}
          API --> FE: Too many failed attempts
        else updated attempts < 5
          API --> FE: Invalid OTP
        end
      end
    end
  end
end
@enduml
```

---

## 15. Suggested Spring Boot constants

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

## 16. Suggested Spring Boot model for Redis session

```java
public class OtpSession {
    private String otpRequestId;
    private String docId;
    private String phone;
    private String phoneMasked;
    private String otpHash;
    private int attempts;
    private int maxAttempts;
    private String status;
    private Instant createdAt;
    private Instant expiresAt;
    private String ip;
    private String channel;
}
```

---

## 17. Implementation notes

### OTP generation
- generate numeric 6-digit OTP using `SecureRandom`
- hash using bcrypt before storing
- never store plaintext OTP in Redis or SQL

### Verification
- compare with `passwordEncoder.matches(inputOtp, otpHash)`
- on success, delete session immediately
- on failure, increment attempts atomically

### Recommended production behavior
- keep only one active OTP per `docId`
- generic success message for request step
- mask phone number in logs and responses
- log audit events in SQL
- reject locked `docId`
- use Redis TTL instead of manual cron cleanup

---

## 18. Final implementation recommendation

For this project, use the following exact approach:

- PostgreSQL/MySQL stores customer master data and audit logs
- Redis stores active OTP sessions, rate-limit counters, and lock keys
- OTP session key is `otp:req:{otpRequestId}`
- current active mapping is `otp:active:doc:{docId}`
- request rate-limit keys are per `docId`, `phone`, and `IP`
- OTP TTL is 300 seconds
- rate-limit and lock TTL are 900 seconds
- verify attempts max is 5
- new OTP invalidates previous OTP for the same `docId`
- verification uses `docId + otpRequestId + otp`

This design is simple, scalable enough for a small/medium system, and clean for Codex implementation.
