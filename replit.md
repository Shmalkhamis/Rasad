# Threat / Suspicious Behavior Detection System

A demo web application simulating a government portal login system (like Absher) that detects suspicious login behaviors and requires additional verification.

## Overview

This system demonstrates how to detect and handle suspicious login attempts by monitoring:
1. **New Device** - Login from an unknown device
2. **New Location** - Login from a different location
3. **Multiple Failed Attempts** - 3+ failed logins in the last 10 minutes

## How to Run

Click the **Run** button or execute in the Shell:
```bash
python main.py
```

The app runs on port 5000.

## Demo Credentials

| Username | Password | Device ID | Location |
|----------|----------|-----------|----------|
| test_user | Password123 | device-001 | Riyadh |
| admin_user | Admin456 | device-admin | Jeddah |

## Testing Suspicious Behavior Detection

### Test 1: New Device
1. Login with `test_user` / `Password123`
2. Use Device ID: `new-device-xyz` (different from `device-001`)
3. Location: `Riyadh` (same as stored)
4. System will flag as suspicious and require OTP verification

### Test 2: New Location
1. Login with `test_user` / `Password123`
2. Device ID: `device-001`
3. Location: `Dubai` (different from `Riyadh`)
4. System will flag as suspicious and require OTP verification

### Test 3: Multiple Failed Attempts
1. Attempt login 3 times with wrong password
2. On 4th attempt with correct credentials, system flags as suspicious

## Project Structure

```
.
├── main.py                 # Main Flask application
├── templates/
│   ├── login.html          # Login form
│   ├── verify.html         # "Is this you?" confirmation
│   ├── verify_otp.html     # OTP entry form
│   ├── success.html        # Normal login success
│   ├── login_approved.html # OTP-verified login success
│   ├── blocked.html        # Blocked login message
│   └── logs.html           # Admin dashboard
└── threat_detection.db     # SQLite database (auto-created)
```

## Routes

| Route | Method | Description |
|-------|--------|-------------|
| `/` | GET | Redirects to login |
| `/login` | GET/POST | Login form and processing |
| `/verify/<id>` | GET | Suspicious activity verification |
| `/verify_otp/<id>` | GET/POST | OTP verification |
| `/block_login/<id>` | POST | Block suspicious login |
| `/success` | GET | Normal login success page |
| `/login_approved` | GET | OTP-verified success page |
| `/blocked` | GET | Blocked login page |
| `/dashboard/logs` | GET | View last 20 login attempts |
| `/logout` | GET | Clear session and logout |

## Database Tables

### users
- `id`, `username`, `password_hash`, `phone`, `last_device_id`, `last_location`

### login_attempts
- `id`, `user_id`, `timestamp`, `device_id`, `location`, `ip_address`
- `result`, `is_suspicious`, `suspicious_reason`, `is_blocked`
- `otp_code`, `otp_verified`, `username_attempted`

## Recent Changes

- 2025-11-30: Initial implementation of threat detection system
  - Flask application with SQLAlchemy ORM
  - Three suspicious behavior detection mechanisms
  - OTP simulation for verification
  - Admin dashboard for login attempt logs
