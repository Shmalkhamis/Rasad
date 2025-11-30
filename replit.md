# Rased رصد - Threat Detection System

A demo web application simulating a government portal login system (like Absher) that detects suspicious login behaviors and requires additional verification using an AI-powered risk engine.

## Overview

This system demonstrates how to detect and handle suspicious login attempts by monitoring:
1. **New Device** - Login from an unknown device (tracked via browser cookie)
2. **New Location** - Login from a different IP address
3. **Multiple Failed Attempts** - 3+ failed logins in the last 10 minutes

## Verification Methods

When suspicious activity is detected, users can verify their identity via:
1. **OTP Verification** - Traditional one-time password sent to phone
2. **Nafath (نفاذ)** - Simulated Saudi government unified authentication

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

## AI Risk Engine

The system includes a simulated AI risk engine that calculates a risk score and provides recommendations:

### Risk Score Calculation
| Factor | Points |
|--------|--------|
| New Device | +40 |
| New Location | +40 |
| Multiple Failed Attempts | +20 |

### AI Recommendations
| Risk Score | Recommendation | Action |
|------------|----------------|--------|
| 0-39 | ALLOW | Normal login (green) |
| 40-69 | REVIEW | Requires OTP verification (yellow) |
| 70-100 | BLOCK | High risk, requires verification (red) |

### UI Features
- **Verification Page**: Displays AI risk score with progress bar, recommendation badge, and risk description
- **Logs Dashboard**: Shows Risk Score column with color-coded bars and AI Recommendation badges
- **Bilingual Support**: All AI-related text available in Arabic and English

## Automatic Security Detection

The system automatically captures:
- **Device ID**: Generated as a UUID and stored in a browser cookie (persists for 1 year)
- **Location**: Captured from the client's IP address

Users do NOT manually enter device or location information - it's all automatic.

## Testing Suspicious Behavior Detection

### Test 1: New Device Detection
1. Login with `test_user` / `Password123` (establishes baseline)
2. Clear your browser cookies (simulates new device)
3. Login again - system will detect NEW_DEVICE (risk score: 40) and require OTP

### Test 2: New Location Detection
Since location is based on IP address, this triggers when:
- Logging in from a different network/IP
- For demo purposes, the first login establishes the IP baseline

### Test 3: Multiple Failed Attempts
1. Attempt login 3 times with wrong password
2. On 4th attempt with correct credentials, system flags as suspicious

### Test 4: High Risk (Multiple Factors)
- New device + New location = Risk Score 80 (BLOCK recommendation)
- New device + Multiple failed = Risk Score 60 (REVIEW recommendation)

## Project Structure

```
.
├── main.py                 # Main Flask application with AI risk engine
├── templates/
│   ├── login.html          # Login form (username/password only)
│   ├── verify.html         # "Is this you?" + AI risk analysis panel
│   ├── verify_otp.html     # OTP entry form
│   ├── success.html        # Normal login success
│   ├── login_approved.html # OTP-verified login success
│   ├── blocked.html        # Blocked login message
│   └── logs.html           # Admin dashboard with AI columns
└── threat_detection.db     # SQLite database (auto-created)
```

## Routes

| Route | Method | Description |
|-------|--------|-------------|
| `/` | GET | Redirects to login |
| `/login` | GET/POST | Login form and processing |
| `/toggle_language` | GET | Switch between Arabic/English |
| `/verify/<id>` | GET | Suspicious activity verification with AI panel |
| `/verify_otp/<id>` | GET/POST | OTP verification |
| `/nafath_start/<id>` | GET | Nafath verification page |
| `/nafath_confirm/<id>` | POST | Approve login via Nafath |
| `/nafath_reject/<id>` | POST | Reject login via Nafath |
| `/external_alert/<id>` | GET | External security alert notification page |
| `/block_login/<id>` | POST | Block suspicious login |
| `/success` | GET | Normal login success page |
| `/login_approved` | GET | OTP-verified success page |
| `/blocked` | GET | Blocked login page |
| `/dashboard/logs` | GET | View last 20 login attempts with AI scores |
| `/logout` | GET | Clear session and logout |

## Database Tables

### users
- `id`, `username`, `password_hash`, `phone`, `last_device_id`, `last_location`

### login_attempts
- `id`, `user_id`, `timestamp`, `device_id`, `location`, `ip_address`
- `result`, `is_suspicious`, `suspicious_reason`, `is_blocked`
- `otp_code`, `otp_verified`, `username_attempted`
- `risk_score` (0-100), `ai_recommendation` (ALLOW/REVIEW/BLOCK)
- `verification_method` (otp/nafath/null)

## UI Design

The interface follows the Absher government portal style:
- **Primary Color**: Rased green (#0C9C57) on white background
- **Layout**: Clean, centered cards with rounded corners and soft shadows
- **Header**: Green header bar with "Rased" branding
- **RTL Support**: Arabic-first with right-to-left layout and language toggle (EN/ع)
- **Typography**: System UI fonts with Arabic support
- **AI Panel**: Dark gradient panel with risk score visualization and recommendation badges

## Recent Changes

- 2025-11-30: Added External Security Alert Notification
  - New /external_alert/<id> route for push notification-style alerts
  - Blurred dark background with centered notification card
  - Shows login details: time, device, location, risk score
  - "Yes, this is me" and "This wasn't me" action buttons
  - Logs dashboard has "Send Alert" button for suspicious logins
  - Slide-in animation for notification appearance

- 2025-11-30: Made UI Production-Ready
  - Removed all simulation/demo language from templates
  - Nafath buttons now show "Approve Request" / "Reject Request" (production labels)
  - OTP page no longer displays the code, shows "sent to registered mobile" message
  - Removed demo credentials from login page
  - All pages now look like real government identity verification flows

- 2025-11-30: Added Nafath Verification Method
  - New verification_method field in login_attempts (otp/nafath/null)
  - Nafath button on verification page with bilingual support
  - nafath.html with approve/reject buttons
  - nafath_rejected.html for rejected login requests
  - Logs dashboard shows verification method column (OTP/Nafath badges)
  - Routes: /nafath_start, /nafath_confirm, /nafath_reject

- 2025-11-30: Added AI Risk Engine
  - Risk score calculation (NEW_DEVICE +40, NEW_LOCATION +40, MULTIPLE_FAILED +20)
  - AI recommendations (ALLOW/REVIEW/BLOCK based on score thresholds)
  - Verification page shows AI risk panel with score bar, recommendation, and description
  - Logs dashboard shows Risk Score and AI Recommendation columns with color coding
  - Bilingual AI text support (Arabic/English)

- 2025-11-30: Complete bilingual support
  - Language toggle switches between Arabic RTL and English LTR
  - Language preference stored in cookie for 1 year
  - All pages fully translated

- 2025-11-30: System rebranded to "Rased رصد"

- 2025-11-30: Updated to automatic device/location detection
  - Device ID now auto-generated as UUID and stored in cookie
  - Location now captured from IP address automatically
  - Removed manual device_id and location input fields from login form
