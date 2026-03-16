#!/usr/bin/env python3
"""TOTP (Time-based One-Time Password) — RFC 6238."""
import hmac, hashlib, struct, time, sys, base64

def hotp(secret, counter, digits=6):
    if isinstance(secret, str): secret = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    msg = struct.pack(">Q", counter)
    h = hmac.new(secret, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0f
    code = struct.unpack(">I", h[offset:offset+4])[0] & 0x7fffffff
    return str(code % 10**digits).zfill(digits)

def totp(secret, period=30, digits=6):
    counter = int(time.time()) // period
    return hotp(secret, counter, digits)

def remaining(period=30):
    return period - (int(time.time()) % period)

if __name__ == "__main__":
    secret = sys.argv[1] if len(sys.argv) > 1 else "JBSWY3DPEHPK3PXP"
    code = totp(secret)
    print(f"TOTP: {code} ({remaining()}s remaining)")
    # Verify consecutive codes differ
    c1 = hotp(secret.upper().encode(), 0); c2 = hotp(secret.upper().encode(), 1)
    print(f"HOTP(0): {c1}, HOTP(1): {c2}")
