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
