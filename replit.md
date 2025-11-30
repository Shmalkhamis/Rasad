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

## Anomaly Detection Engine

In addition to the AI Risk Engine, the system features a behavioral anomaly detection engine that identifies unusual patterns:

### Anomaly Score Calculation
| Factor | Points | Description |
|--------|--------|-------------|
| Unusual Login Time | +30 | Login outside normal hours (8AM-10PM) |
| New/Changed Location | +40 | Login from a different IP than baseline |
| Unusual Device | +30 | Login from an unrecognized device |
| High Failed Frequency | +20 | 2+ failed attempts in last 10 minutes |

### Anomaly Thresholds
| Anomaly Score | Status | Action |
|---------------|--------|--------|
| 0-49 | Normal | No additional verification |
| 50-69 | Medium Risk | Triggers verification flow |
| 70-100 | High Risk | Triggers verification flow |

### UI Features
- **Verification Page**: Displays anomaly panel (orange gradient) with score, bar, and detected reasons
- **Logs Dashboard**: Shows Anomaly Score and Anomaly Reasons columns with color coding
- **Bilingual Support**: All anomaly text available in Arabic and English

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

## Suspicious Activity Dashboard

The system includes a comprehensive analytics dashboard at `/dashboard/suspicious`:

### Summary Cards
- **Suspicious Attempts** - Total count of flagged logins
- **Blocked by Rased** - Logins blocked by user/system
- **Verified Activity** - Successfully verified logins (OTP or Nafath)
- **High-Risk Attempts** - Logins with risk score >= 70

### Statistics
- Average Risk Score across all suspicious attempts
- Average Anomaly Score
- Most Common Suspicious Reason

### Charts (Chart.js)
- **Bar Chart**: Suspicious Reasons distribution (NEW_DEVICE, NEW_LOCATION, etc.)
- **Pie Chart**: AI Recommendations breakdown (ALLOW/REVIEW/BLOCK)
- **Line Chart**: Timeline of suspicious attempts (24h hourly or 7d daily view)

### Filters
- Date range (from/to)
- Username search
- Risk level (Low <40, Medium 40-69, High >=70)
- Verification method (OTP/Nafath)

### Data Table
Shows all suspicious login attempts with:
- ID, Username, Timestamp
- Device ID, Location
- Risk Score, Anomaly Score
- AI Recommendation
- Verification Method (OTP/Nafath)
- Status (Blocked/Verified/Pending)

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
│   ├── logs.html           # Admin dashboard with AI columns
│   └── suspicious_dashboard.html # Threat analytics dashboard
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
| `/dashboard/suspicious` | GET | Threat analytics dashboard with charts and filters |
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
- `anomaly_score` (0-100), `anomaly_reasons` (comma-separated list)

## UI Design

The interface follows the Absher government portal style:
- **Primary Color**: Rased green (#0C9C57) on white background
- **Layout**: Clean, centered cards with rounded corners and soft shadows
- **Header**: Green header bar with "Rased" branding
- **RTL Support**: Arabic-first with right-to-left layout and language toggle (EN/ع)
- **Typography**: System UI fonts with Arabic support
- **AI Panel**: Dark gradient panel with risk score visualization and recommendation badges

## Recent Changes

- 2025-11-30: Added Suspicious Activity Dashboard
  - New /dashboard/suspicious route with comprehensive threat analytics
  - Summary cards: Suspicious Attempts, Blocked by Rased, Verified Activity, High-Risk Attempts
  - Statistics row: Average Risk Score, Average Anomaly Score, Most Common Reason
  - Charts using Chart.js: Bar chart (suspicious reasons), Pie chart (AI recommendations), Line chart (timeline)
  - Filters: date range, username, risk level, verification method
  - Data table with all suspicious login attempts (sortable, responsive)
  - Timeline toggle: Last 24 hours (hourly) or Last 7 days (daily)
  - Navigation links added to login and logs pages
  - Full RTL/LTR bilingual support (Arabic/English)
  - Responsive design with mobile-friendly layout

- 2025-11-30: Added Anomaly Detection Engine
  - New detect_anomalies() function analyzes behavioral patterns
  - Checks: unusual login time (outside 8am-10pm), location changes, device changes, failed attempt frequency
  - Anomaly score (0-100) with scoring: time +30, location +40, device +30, failed attempts +20
  - Triggers verification when anomaly_score >= 50
  - Verification page shows dedicated orange-gradient anomaly panel with score bar and detected reasons
  - Logs dashboard shows Anomaly Score and Anomaly Reasons columns with color coding
  - New database fields: anomaly_score, anomaly_reasons
  - Full bilingual support for all anomaly text (Arabic/English)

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
