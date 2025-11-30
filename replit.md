# Threat / Suspicious Behavior Detection System

A demo web application simulating a government portal login system (like Absher) that detects suspicious login behaviors and requires additional verification.

## Overview

This system demonstrates how to detect and handle suspicious login attempts by monitoring:
1. **New Device** - Login from an unknown device (tracked via browser cookie)
2. **New Location** - Login from a different IP address
3. **Multiple Failed Attempts** - 3+ failed logins in the last 10 minutes

## How to Run

Click the **Run** button or execute in the Shell:
```bash
python main.py
```

The app runs on port 5000.

## Demo Credentials

| Username | Password |
|----------|----------|
| test_user | Password123 |
| admin_user | Admin456 |

## Automatic Security Detection

The system automatically captures:
- **Device ID**: Generated as a UUID and stored in a browser cookie (persists for 1 year)
- **Location**: Captured from the client's IP address

Users do NOT manually enter device or location information - it's all automatic.

## Testing Suspicious Behavior Detection

### Test 1: New Device Detection
1. Login with `test_user` / `Password123` (establishes baseline)
2. Clear your browser cookies (simulates new device)
3. Login again - system will detect NEW_DEVICE and require OTP

### Test 2: New Location Detection
Since location is based on IP address, this triggers when:
- Logging in from a different network/IP
- For demo purposes, the first login establishes the IP baseline

### Test 3: Multiple Failed Attempts
1. Attempt login 3 times with wrong password
2. On 4th attempt with correct credentials, system flags as suspicious

## Project Structure

```
.
├── main.py                 # Main Flask application
├── templates/
│   ├── login.html          # Login form (username/password only)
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

## UI Design

The interface follows the Absher government portal style:
- **Primary Color**: Absher green (#0C9C57) on white background
- **Layout**: Clean, centered cards with rounded corners and soft shadows
- **Header**: Green header bar with "Absher Threat Monitor" branding
- **RTL Support**: Arabic-first with right-to-left layout and language toggle (EN/ع)
- **Typography**: System UI fonts with Arabic support
- **Buttons**: Solid green with white text, hover states

## Recent Changes

- 2025-11-30: Updated UI to Absher portal style
  - Green (#0C9C57) primary color theme
  - RTL Arabic layout with language toggle
  - Clean government e-service portal design
  - Arabic labels and messages throughout

- 2025-11-30: Updated to automatic device/location detection
  - Device ID now auto-generated as UUID and stored in cookie
  - Location now captured from IP address automatically
  - Removed manual device_id and location input fields from login form
  - Users start with no baseline; first login establishes it
  
- 2025-11-30: Initial implementation of threat detection system
  - Flask application with SQLAlchemy ORM
  - Three suspicious behavior detection mechanisms
  - OTP simulation for verification
  - Admin dashboard for login attempt logs
