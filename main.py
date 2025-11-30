"""
============================================================
THREAT / SUSPICIOUS BEHAVIOR DETECTION SYSTEM - DEMO
============================================================

HOW TO RUN IN REPLIT:
1. Click the "Run" button, or
2. In the Shell, run: python main.py

This demo simulates a login system that detects suspicious behaviors
and triggers extra verification before allowing login.

SUSPICIOUS BEHAVIORS DETECTED:
1. NEW_DEVICE - Login from a device different than the last known device
2. NEW_LOCATION - Login from a location different than the last known location  
3. MULTIPLE_FAILED_ATTEMPTS - 3+ failed login attempts in the last 10 minutes

============================================================
"""

import os
import random
import string
import uuid
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, flash, session, make_response
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SESSION_SECRET', 'dev-secret-key-change-in-production')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///threat_detection.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# ============================================================
# LANGUAGE SUPPORT
# ============================================================

@app.context_processor
def inject_lang():
    lang = request.cookies.get('language', 'ar')
    return {'lang': lang, 'is_rtl': lang == 'ar'}

@app.route('/toggle_language')
def toggle_language():
    current_lang = request.cookies.get('language', 'ar')
    new_lang = 'en' if current_lang == 'ar' else 'ar'
    response = make_response(redirect(request.referrer or url_for('login')))
    response.set_cookie('language', new_lang, max_age=365*24*60*60, httponly=True, samesite='Lax')
    return response


# ============================================================
# DATABASE MODELS
# ============================================================

class User(db.Model):
    """
    User model stores basic user information.
    - last_device_id: The device ID from the user's most recent successful login
    - last_location: The location from the user's most recent successful login
    These fields are used to detect NEW_DEVICE and NEW_LOCATION suspicious behaviors.
    """
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    phone = db.Column(db.String(20), nullable=False)
    last_device_id = db.Column(db.String(100), nullable=True)
    last_location = db.Column(db.String(100), nullable=True)
    
    login_attempts = db.relationship('LoginAttempt', backref='user', lazy=True)
    
    def set_password(self, password):
        """Hash and store the password"""
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        """Verify password against stored hash"""
        return check_password_hash(self.password_hash, password)


class LoginAttempt(db.Model):
    """
    LoginAttempt model tracks all login attempts for auditing and suspicious behavior detection.
    
    Fields:
    - result: "success", "failed", or "success_but_needs_verification"
    - is_suspicious: True if any suspicious behavior was detected
    - suspicious_reason: The reason code (NEW_DEVICE, NEW_LOCATION, MULTIPLE_FAILED_ATTEMPTS)
    - is_blocked: True if the user chose to block this login attempt
    - otp_code: The generated OTP code for verification (stored for demo purposes)
    - otp_verified: True if the OTP was correctly entered
    - risk_score: AI risk score (0-100)
    - ai_recommendation: AI recommendation (ALLOW, REVIEW, BLOCK)
    - verification_method: "otp", "nafath", or null (for non-suspicious logins)
    - anomaly_score: Anomaly detection score (0-100)
    - anomaly_reasons: Comma-separated list of detected anomalies
    """
    __tablename__ = 'login_attempts'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    device_id = db.Column(db.String(100), nullable=True)
    location = db.Column(db.String(100), nullable=True)
    ip_address = db.Column(db.String(50), nullable=True)
    result = db.Column(db.String(50), nullable=False)
    is_suspicious = db.Column(db.Boolean, default=False)
    suspicious_reason = db.Column(db.String(100), nullable=True)
    is_blocked = db.Column(db.Boolean, default=False)
    otp_code = db.Column(db.String(6), nullable=True)
    otp_verified = db.Column(db.Boolean, default=False)
    username_attempted = db.Column(db.String(80), nullable=True)
    risk_score = db.Column(db.Integer, default=0)
    ai_recommendation = db.Column(db.String(20), default='ALLOW')
    verification_method = db.Column(db.String(20), nullable=True)
    anomaly_score = db.Column(db.Integer, default=0)
    anomaly_reasons = db.Column(db.String(500), nullable=True)


# ============================================================
# SUSPICIOUS BEHAVIOR DETECTION FUNCTIONS
# ============================================================

def check_new_device(user, device_id):
    """
    CHECK #1: NEW_DEVICE Detection
    
    Compares the device_id from the current login attempt with the user's
    last_device_id stored in the database.
    
    Returns True if:
    - The user has logged in before (has a last_device_id), AND
    - The current device_id is different from last_device_id
    
    First-time logins (last_device_id is None) are NOT flagged as suspicious.
    """
    if user.last_device_id is None:
        return False
    return user.last_device_id != device_id


def check_new_location(user, location):
    """
    CHECK #2: NEW_LOCATION Detection
    
    Compares the location from the current login attempt with the user's
    last_location stored in the database.
    
    Returns True if:
    - The user has logged in before (has a last_location), AND
    - The current location is different from last_location
    
    First-time logins (last_location is None) are NOT flagged as suspicious.
    """
    if user.last_location is None:
        return False
    return user.last_location.lower() != location.lower()


def check_multiple_failed_attempts(username):
    """
    CHECK #3: MULTIPLE_FAILED_ATTEMPTS Detection
    
    Counts failed login attempts for this username within the last 10 minutes.
    We query by username_attempted (not user_id) because failed logins may not
    have a valid user_id if the username doesn't exist.
    
    Returns True if there are 3 or more failed attempts in that time window.
    
    This helps detect brute-force attacks or account takeover attempts.
    """
    ten_minutes_ago = datetime.utcnow() - timedelta(minutes=10)
    
    failed_count = LoginAttempt.query.filter(
        LoginAttempt.username_attempted == username,
        LoginAttempt.result == 'failed',
        LoginAttempt.timestamp >= ten_minutes_ago
    ).count()
    
    return failed_count >= 3


def generate_otp():
    """
    OTP GENERATION
    
    Generates a random 6-digit OTP code for verification.
    In a production system, this would be sent via SMS.
    For this demo, it's displayed on the verification page.
    """
    return ''.join(random.choices(string.digits, k=6))


def get_suspicious_reason_text(reason):
    """
    Converts suspicious reason codes to human-readable messages.
    """
    reasons = {
        'NEW_DEVICE': 'We detected a login from a new device.',
        'NEW_LOCATION': 'We detected a login from a new location.',
        'MULTIPLE_FAILED_ATTEMPTS': 'We detected multiple failed login attempts on your account.',
        'ANOMALY_DETECTED': 'Anomaly detection identified unusual behavior patterns in this login.'
    }
    return reasons.get(reason, 'We detected unusual activity.')


def calculate_risk_score(is_new_device, is_new_location, multiple_failed_attempts):
    """
    AI RISK ENGINE - Calculate risk score based on suspicious behavior flags.
    
    Scoring logic:
    - NEW_DEVICE: +40 points (moderate risk)
    - NEW_LOCATION: +40 points (moderate risk)
    - MULTIPLE_FAILED_ATTEMPTS: +20 points (concerning pattern)
    
    Returns a score from 0-100.
    """
    score = 0
    if is_new_device:
        score += 40
    if is_new_location:
        score += 40
    if multiple_failed_attempts:
        score += 20
    return min(score, 100)


def get_ai_recommendation(risk_score):
    """
    AI RECOMMENDATION ENGINE - Determine action based on risk score.
    
    - ALLOW: risk_score < 40 (low risk, allow login)
    - REVIEW: 40 <= risk_score < 70 (medium risk, require verification)
    - BLOCK: risk_score >= 70 (high risk, block and require verification)
    """
    if risk_score >= 70:
        return 'BLOCK'
    elif risk_score >= 40:
        return 'REVIEW'
    else:
        return 'ALLOW'


def detect_anomalies(user, current_time, device_id, location, failed_attempts):
    """
    ANOMALY DETECTION ENGINE
    
    Analyzes login behavior patterns to detect anomalies.
    Returns an anomaly score (0-100) and list of detected anomalies.
    
    Scoring:
    - Unusual login time (outside 8am-10pm): +30 points
    - New unusual location: +40 points
    - Unusual device: +30 points
    - High failed login frequency (3+): +20 points
    
    If anomaly_score >= 50, the login should be flagged for verification.
    """
    score = 0
    reasons = []
    
    hour = current_time.hour
    if hour < 8 or hour > 22:
        score += 30
        reasons.append("Unusual login time")
    
    if user.last_location and location != user.last_location:
        score += 40
        reasons.append("New unusual location")
    
    if user.last_device_id and device_id != user.last_device_id:
        score += 30
        reasons.append("Unusual device")
    
    if failed_attempts >= 3:
        score += 20
        reasons.append("High failed login frequency")
    
    return min(score, 100), ", ".join(reasons)


def get_anomaly_reasons_localized(anomaly_reasons, is_rtl):
    """
    Get localized anomaly reason text for display.
    """
    if not anomaly_reasons:
        return ""
    
    translations = {
        'Unusual login time': 'وقت دخول غير معتاد' if is_rtl else 'Unusual login time',
        'New unusual location': 'موقع جديد غير معتاد' if is_rtl else 'New unusual location',
        'Unusual device': 'جهاز غير معتاد' if is_rtl else 'Unusual device',
        'High failed login frequency': 'محاولات فاشلة متكررة' if is_rtl else 'High failed login frequency'
    }
    
    reasons = anomaly_reasons.split(", ")
    localized = []
    for reason in reasons:
        localized.append(translations.get(reason, reason))
    
    return ", ".join(localized)


def get_ai_risk_description(risk_score, is_new_device, is_new_location, multiple_failed_attempts):
    """
    Generate a human-readable description of the AI risk assessment.
    """
    if multiple_failed_attempts:
        if is_new_device and is_new_location:
            return 'High risk: Many failed login attempts, plus login from new device and new location.'
        elif is_new_device:
            return 'High risk: Many failed login attempts, plus login from new device.'
        elif is_new_location:
            return 'High risk: Many failed login attempts, plus login from new location.'
        else:
            return 'High risk: Many failed login attempts on your account.'
    elif is_new_device and is_new_location:
        return 'High risk: Login from new device and new location.'
    elif is_new_device:
        return 'Medium risk: Login from new device.'
    elif is_new_location:
        return 'Medium risk: Login from new location.'
    else:
        return 'Unusual activity detected.'


# ============================================================
# ROUTES
# ============================================================

@app.route('/')
def index():
    """Redirect to login page"""
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    """
    LOGIN ROUTE
    
    GET: Display the login form
    POST: Process login attempt with suspicious behavior detection
    
    AUTOMATIC DETECTION:
    - device_id: Retrieved from cookie, or generated as UUID if not exists
    - location: Automatically captured from client IP address
    """
    device_id = request.cookies.get('device_id')
    new_device_cookie = False
    
    if not device_id:
        device_id = str(uuid.uuid4())
        new_device_cookie = True
    
    if request.method == 'GET':
        response = make_response(render_template('login.html'))
        if new_device_cookie:
            response.set_cookie('device_id', device_id, max_age=365*24*60*60, httponly=True, samesite='Lax')
        return response
    
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    ip_address = request.remote_addr or '127.0.0.1'
    location = ip_address
    
    user = User.query.filter_by(username=username).first()
    
    if not user or not user.check_password(password):
        login_attempt = LoginAttempt(
            user_id=user.id if user else None,
            username_attempted=username,
            device_id=device_id,
            location=location,
            ip_address=ip_address,
            result='failed',
            is_suspicious=False,
            risk_score=0,
            ai_recommendation='ALLOW'
        )
        db.session.add(login_attempt)
        db.session.commit()
        
        flash('Invalid credentials. Please try again.', 'error')
        response = make_response(render_template('login.html'))
        if new_device_cookie:
            response.set_cookie('device_id', device_id, max_age=365*24*60*60, httponly=True, samesite='Lax')
        return response
    
    suspicious_reasons = []
    is_new_device = check_new_device(user, device_id)
    is_new_location = check_new_location(user, location)
    multiple_failed = check_multiple_failed_attempts(username)
    
    if is_new_device:
        suspicious_reasons.append('NEW_DEVICE')
    
    if is_new_location:
        suspicious_reasons.append('NEW_LOCATION')
    
    if multiple_failed:
        suspicious_reasons.append('MULTIPLE_FAILED_ATTEMPTS')
    
    # AI RISK ENGINE: Calculate risk score and recommendation
    risk_score = calculate_risk_score(is_new_device, is_new_location, multiple_failed)
    ai_recommendation = get_ai_recommendation(risk_score)
    
    # ANOMALY DETECTION ENGINE: Analyze behavior patterns
    ten_minutes_ago = datetime.utcnow() - timedelta(minutes=10)
    failed_count = LoginAttempt.query.filter(
        LoginAttempt.username_attempted == username,
        LoginAttempt.result == 'failed',
        LoginAttempt.timestamp >= ten_minutes_ago
    ).count()
    
    anomaly_score, anomaly_reasons = detect_anomalies(
        user, datetime.utcnow(), device_id, location, failed_count
    )
    
    # Determine if verification is needed
    is_suspicious = len(suspicious_reasons) > 0
    anomaly_triggered = anomaly_score >= 50
    needs_verification = is_suspicious or ai_recommendation in ['REVIEW', 'BLOCK'] or anomaly_triggered
    
    if anomaly_triggered and not is_suspicious:
        is_suspicious = True
        suspicious_reasons.append('ANOMALY_DETECTED')
    
    if needs_verification:
        otp_code = "123456"  # Fixed demo OTP code
        login_attempt = LoginAttempt(
            user_id=user.id,
            username_attempted=username,
            device_id=device_id,
            location=location,
            ip_address=ip_address,
            result='success_but_needs_verification',
            is_suspicious=is_suspicious,
            suspicious_reason=suspicious_reasons[0] if suspicious_reasons else None,
            otp_code=otp_code,
            risk_score=risk_score,
            ai_recommendation=ai_recommendation,
            anomaly_score=anomaly_score,
            anomaly_reasons=anomaly_reasons if anomaly_reasons else None
        )
        db.session.add(login_attempt)
        db.session.commit()
        
        response = make_response(redirect(url_for('verify', login_attempt_id=login_attempt.id)))
        if new_device_cookie:
            response.set_cookie('device_id', device_id, max_age=365*24*60*60, httponly=True, samesite='Lax')
        return response
    
    login_attempt = LoginAttempt(
        user_id=user.id,
        username_attempted=username,
        device_id=device_id,
        location=location,
        ip_address=ip_address,
        result='success',
        is_suspicious=False,
        risk_score=risk_score,
        ai_recommendation=ai_recommendation,
        anomaly_score=anomaly_score,
        anomaly_reasons=anomaly_reasons if anomaly_reasons else None
    )
    db.session.add(login_attempt)
    
    user.last_device_id = device_id
    user.last_location = location
    
    db.session.commit()
    
    session['user_id'] = user.id
    session['username'] = user.username
    
    response = make_response(redirect(url_for('success')))
    if new_device_cookie:
        response.set_cookie('device_id', device_id, max_age=365*24*60*60, httponly=True, samesite='Lax')
    return response


@app.route('/verify/<int:login_attempt_id>')
def verify(login_attempt_id):
    """
    VERIFICATION ROUTE
    
    Displayed when a login attempt is flagged as suspicious.
    Shows the reason for the flag, AI risk assessment, and asks "Is this you?"
    """
    login_attempt = LoginAttempt.query.get_or_404(login_attempt_id)
    
    if login_attempt.is_blocked:
        return redirect(url_for('blocked'))
    
    if login_attempt.otp_verified:
        return redirect(url_for('success'))
    
    reason_text = get_suspicious_reason_text(login_attempt.suspicious_reason)
    user = User.query.get(login_attempt.user_id)
    
    # Determine flags for risk description
    is_new_device = login_attempt.suspicious_reason and 'NEW_DEVICE' in str(login_attempt.suspicious_reason)
    is_new_location = login_attempt.suspicious_reason and 'NEW_LOCATION' in str(login_attempt.suspicious_reason)
    multiple_failed = login_attempt.suspicious_reason and 'MULTIPLE_FAILED_ATTEMPTS' in str(login_attempt.suspicious_reason)
    
    risk_description = get_ai_risk_description(
        login_attempt.risk_score,
        is_new_device,
        is_new_location,
        multiple_failed
    )
    
    return render_template('verify.html', 
                         login_attempt=login_attempt,
                         reason_text=reason_text,
                         phone=user.phone if user else 'Unknown',
                         risk_description=risk_description)


@app.route('/verify_otp_start/<int:login_attempt_id>', methods=['POST'])
def verify_otp_start(login_attempt_id):
    """
    OTP START ROUTE
    
    Called when user clicks "Yes, this is me" on the verification page.
    Sets verification_method to 'otp' and redirects to the OTP entry page.
    """
    login_attempt = LoginAttempt.query.get_or_404(login_attempt_id)
    
    if login_attempt.is_blocked:
        return redirect(url_for('blocked'))
    
    login_attempt.verification_method = 'otp'
    db.session.commit()
    
    return redirect(url_for('verify_otp_page', login_attempt_id=login_attempt_id))


@app.route('/verify_otp/<int:login_attempt_id>', methods=['GET', 'POST'])
def verify_otp_page(login_attempt_id):
    """
    OTP VERIFICATION ROUTE
    
    GET: Display the OTP entry form (with simulated OTP shown for demo)
    POST: Verify the entered OTP
    
    OTP VERIFICATION LOGIC:
    - If OTP matches: Mark as verified, update user's device/location, log in
    - If OTP doesn't match: Show error, allow retry
    """
    login_attempt = LoginAttempt.query.get_or_404(login_attempt_id)
    
    if login_attempt.is_blocked:
        return redirect(url_for('blocked'))
    
    if login_attempt.otp_verified:
        return redirect(url_for('success'))
    
    user = User.query.get(login_attempt.user_id)
    
    if request.method == 'GET':
        return render_template('verify_otp.html',
                             login_attempt=login_attempt,
                             phone=user.phone if user else 'Unknown',
                             otp_code=login_attempt.otp_code)
    
    entered_otp = request.form.get('otp', '').strip()
    
    if entered_otp == login_attempt.otp_code:
        login_attempt.otp_verified = True
        login_attempt.is_blocked = False
        login_attempt.result = 'success'
        
        if user:
            user.last_device_id = login_attempt.device_id
            user.last_location = login_attempt.location
        
        db.session.commit()
        
        session['user_id'] = user.id
        session['username'] = user.username
        
        return redirect(url_for('login_approved'))
    
    flash('Incorrect OTP. Please try again.', 'error')
    return render_template('verify_otp.html',
                         login_attempt=login_attempt,
                         phone=user.phone if user else 'Unknown',
                         otp_code=login_attempt.otp_code)


@app.route('/block_login/<int:login_attempt_id>', methods=['POST'])
def block_login(login_attempt_id):
    """
    BLOCK LOGIN ROUTE
    
    Called when user clicks "No, block this login" on the verification page.
    Marks the login attempt as blocked and does NOT update the user's
    last_device_id or last_location.
    """
    login_attempt = LoginAttempt.query.get_or_404(login_attempt_id)
    
    login_attempt.is_blocked = True
    login_attempt.result = 'blocked'
    db.session.commit()
    
    return redirect(url_for('blocked'))


# ============================================================
# NAFATH VERIFICATION ROUTES
# ============================================================

@app.route('/nafath_start/<int:login_attempt_id>')
def nafath_start(login_attempt_id):
    """
    NAFATH START ROUTE
    
    Shows a simulated Nafath verification page.
    User can approve or reject the login request.
    Only allows suspicious login attempts that need verification.
    """
    login_attempt = LoginAttempt.query.get_or_404(login_attempt_id)
    
    if login_attempt.is_blocked:
        return redirect(url_for('blocked'))
    
    if login_attempt.otp_verified:
        return redirect(url_for('success'))
    
    if not login_attempt.is_suspicious and login_attempt.result != 'success_but_needs_verification':
        return redirect(url_for('login'))
    
    login_attempt.verification_method = 'nafath'
    db.session.commit()
    
    user = User.query.get(login_attempt.user_id)
    
    return render_template('nafath.html',
                          login_attempt=login_attempt,
                          username=user.username if user else 'Unknown')


@app.route('/nafath_confirm/<int:login_attempt_id>', methods=['POST'])
def nafath_confirm(login_attempt_id):
    """
    NAFATH CONFIRM ROUTE
    
    Called when user approves the login via Nafath.
    Treats this as successful verification (similar to correct OTP).
    """
    login_attempt = LoginAttempt.query.get_or_404(login_attempt_id)
    
    if login_attempt.is_blocked:
        return redirect(url_for('blocked'))
    
    login_attempt.otp_verified = True
    login_attempt.is_blocked = False
    login_attempt.result = 'success'
    login_attempt.verification_method = 'nafath'
    
    user = User.query.get(login_attempt.user_id)
    if user:
        user.last_device_id = login_attempt.device_id
        user.last_location = login_attempt.location
    
    db.session.commit()
    
    session['user_id'] = user.id if user else None
    session['username'] = user.username if user else 'User'
    
    return redirect(url_for('login_approved'))


@app.route('/nafath_reject/<int:login_attempt_id>', methods=['POST'])
def nafath_reject(login_attempt_id):
    """
    NAFATH REJECT ROUTE
    
    Called when user rejects the login via Nafath.
    Marks the login attempt as blocked.
    """
    login_attempt = LoginAttempt.query.get_or_404(login_attempt_id)
    
    login_attempt.is_blocked = True
    login_attempt.result = 'blocked'
    login_attempt.verification_method = 'nafath'
    db.session.commit()
    
    return render_template('nafath_rejected.html')


# ============================================================
# EXTERNAL SECURITY ALERT
# ============================================================

@app.route('/external_alert/<int:login_attempt_id>')
def external_alert(login_attempt_id):
    """
    EXTERNAL SECURITY ALERT ROUTE
    
    Shows a push notification-style security alert for suspicious login attempts.
    Only accessible for suspicious attempts that are pending verification.
    """
    login_attempt = LoginAttempt.query.get_or_404(login_attempt_id)
    
    if login_attempt.is_blocked:
        return redirect(url_for('blocked'))
    
    if login_attempt.otp_verified:
        return redirect(url_for('success'))
    
    if not login_attempt.is_suspicious and login_attempt.result != 'success_but_needs_verification':
        return redirect(url_for('login'))
    
    user = User.query.get(login_attempt.user_id)
    
    return render_template('external_alert.html',
                          login_attempt=login_attempt,
                          username=user.username if user else 'Unknown')


@app.route('/success')
def success():
    """Success page after normal login"""
    username = session.get('username', 'User')
    return render_template('success.html', username=username)


@app.route('/login_approved')
def login_approved():
    """Success page after OTP verification"""
    username = session.get('username', 'User')
    return render_template('login_approved.html', username=username)


@app.route('/blocked')
def blocked():
    """Page shown when a login is blocked"""
    return render_template('blocked.html')


@app.route('/dashboard/logs')
def dashboard_logs():
    """
    ADMIN DASHBOARD - LOGIN ATTEMPTS LOG
    
    Displays the last 20 login attempts for debugging and demo purposes.
    Shows all fields including suspicious flags and OTP status.
    """
    login_attempts = LoginAttempt.query.order_by(
        LoginAttempt.timestamp.desc()
    ).limit(20).all()
    
    return render_template('logs.html', login_attempts=login_attempts)


@app.route('/dashboard/suspicious')
def dashboard_suspicious():
    """
    SUSPICIOUS ACTIVITY SUMMARY + DASHBOARD
    
    Displays comprehensive analytics and statistics for suspicious login attempts:
    - Summary cards with key metrics
    - Charts for visual analysis (Chart.js)
    - Filterable table of all suspicious attempts
    - Timeline data for trend analysis
    """
    date_from = request.args.get('date_from', '')
    date_to = request.args.get('date_to', '')
    username_filter = request.args.get('username', '')
    risk_level = request.args.get('risk_level', '')
    verification_method = request.args.get('verification_method', '')
    time_range = request.args.get('time_range', '7d')
    
    query = LoginAttempt.query.filter(LoginAttempt.is_suspicious == True)
    
    if date_from:
        try:
            from_date = datetime.strptime(date_from, '%Y-%m-%d')
            query = query.filter(LoginAttempt.timestamp >= from_date)
        except ValueError:
            pass
    
    if date_to:
        try:
            to_date = datetime.strptime(date_to, '%Y-%m-%d') + timedelta(days=1)
            query = query.filter(LoginAttempt.timestamp < to_date)
        except ValueError:
            pass
    
    if username_filter:
        query = query.filter(LoginAttempt.username_attempted.ilike(f'%{username_filter}%'))
    
    if risk_level:
        if risk_level == 'low':
            query = query.filter(LoginAttempt.risk_score < 40)
        elif risk_level == 'medium':
            query = query.filter(LoginAttempt.risk_score >= 40, LoginAttempt.risk_score < 70)
        elif risk_level == 'high':
            query = query.filter(LoginAttempt.risk_score >= 70)
    
    if verification_method:
        query = query.filter(LoginAttempt.verification_method == verification_method)
    
    suspicious_attempts = query.order_by(LoginAttempt.timestamp.desc()).all()
    
    all_suspicious = LoginAttempt.query.filter(LoginAttempt.is_suspicious == True).all()
    
    total_suspicious = len(all_suspicious)
    total_blocked = sum(1 for a in all_suspicious if a.is_blocked)
    total_verified = sum(1 for a in all_suspicious if a.otp_verified or (a.verification_method in ('otp', 'nafath') and a.result == 'success'))
    high_risk_count = sum(1 for a in all_suspicious if (a.risk_score or 0) >= 70)
    
    avg_risk_score = 0
    avg_anomaly_score = 0
    if all_suspicious:
        avg_risk_score = round(sum(a.risk_score or 0 for a in all_suspicious) / len(all_suspicious), 1)
        avg_anomaly_score = round(sum(a.anomaly_score or 0 for a in all_suspicious) / len(all_suspicious), 1)
    
    suspicious_reasons_count = {}
    anomaly_reasons_count = {}
    ai_recommendations_count = {'ALLOW': 0, 'REVIEW': 0, 'BLOCK': 0}
    
    for attempt in all_suspicious:
        if attempt.suspicious_reason:
            reasons = attempt.suspicious_reason.split(',')
            for reason in reasons:
                reason = reason.strip()
                suspicious_reasons_count[reason] = suspicious_reasons_count.get(reason, 0) + 1
        
        if attempt.anomaly_reasons:
            reasons = attempt.anomaly_reasons.split(',')
            for reason in reasons:
                reason = reason.strip()
                anomaly_reasons_count[reason] = anomaly_reasons_count.get(reason, 0) + 1
        
        rec = attempt.ai_recommendation or 'ALLOW'
        if rec in ai_recommendations_count:
            ai_recommendations_count[rec] += 1
    
    if time_range == '24h':
        time_cutoff = datetime.utcnow() - timedelta(hours=24)
    else:
        time_cutoff = datetime.utcnow() - timedelta(days=7)
    
    timeline_attempts = LoginAttempt.query.filter(
        LoginAttempt.is_suspicious == True,
        LoginAttempt.timestamp >= time_cutoff
    ).order_by(LoginAttempt.timestamp.asc()).all()
    
    timeline_data = {}
    for attempt in timeline_attempts:
        if time_range == '24h':
            key = attempt.timestamp.strftime('%Y-%m-%d %H:00')
        else:
            key = attempt.timestamp.strftime('%Y-%m-%d')
        timeline_data[key] = timeline_data.get(key, 0) + 1
    
    if time_range == '24h':
        now = datetime.utcnow()
        for i in range(24):
            hour_start = now - timedelta(hours=i)
            key = hour_start.strftime('%Y-%m-%d %H:00')
            if key not in timeline_data:
                timeline_data[key] = 0
        timeline_data = dict(sorted(timeline_data.items()))
    else:
        now = datetime.utcnow()
        for i in range(7):
            day = now - timedelta(days=i)
            key = day.strftime('%Y-%m-%d')
            if key not in timeline_data:
                timeline_data[key] = 0
        timeline_data = dict(sorted(timeline_data.items()))
    
    timeline_labels = list(timeline_data.keys())
    timeline_values = list(timeline_data.values())
    
    suspicious_reasons_labels = list(suspicious_reasons_count.keys()) if suspicious_reasons_count else []
    suspicious_reasons_values = list(suspicious_reasons_count.values()) if suspicious_reasons_count else []
    
    most_common_reason = suspicious_reasons_labels[0] if suspicious_reasons_labels else None
    
    return render_template('suspicious_dashboard.html',
                          suspicious_attempts=suspicious_attempts,
                          total_suspicious=total_suspicious,
                          total_blocked=total_blocked,
                          total_verified=total_verified,
                          high_risk_count=high_risk_count,
                          avg_risk_score=avg_risk_score,
                          avg_anomaly_score=avg_anomaly_score,
                          suspicious_reasons_count=suspicious_reasons_count,
                          anomaly_reasons_count=anomaly_reasons_count,
                          ai_recommendations_count=ai_recommendations_count,
                          timeline_labels=timeline_labels,
                          timeline_values=timeline_values,
                          suspicious_reasons_labels=suspicious_reasons_labels,
                          suspicious_reasons_values=suspicious_reasons_values,
                          most_common_reason=most_common_reason,
                          date_from=date_from,
                          date_to=date_to,
                          username_filter=username_filter,
                          risk_level=risk_level,
                          verification_method=verification_method,
                          time_range=time_range)


@app.route('/logout')
def logout():
    """Clear session and redirect to login"""
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


# ============================================================
# DATABASE INITIALIZATION AND SEED DATA
# ============================================================

def init_db():
    """
    Initialize the database and seed demo users.
    
    DEMO USERS:
    1. test_user / Password123 - Standard demo user
    2. admin_user / Admin456 - Second demo user
    
    Users start with NO last_device_id or last_location set.
    The first successful login establishes the baseline.
    Subsequent logins from different devices/IPs will trigger suspicious behavior detection.
    """
    demo_passwords = {
        'test_user': 'Password123',
        'admin_user': 'Admin456'
    }
    
    with app.app_context():
        db.create_all()
        
        if User.query.count() == 0:
            user1 = User(
                username='test_user',
                phone='+9665xxxxxxx',
                last_device_id=None,
                last_location=None
            )
            user1.set_password('Password123')
            
            user2 = User(
                username='admin_user',
                phone='+9665yyyyyyy',
                last_device_id=None,
                last_location=None
            )
            user2.set_password('Admin456')
            
            db.session.add(user1)
            db.session.add(user2)
            db.session.commit()
        
        print("\n" + "=" * 40)
        print("=== Rasad Test Users Loaded ===")
        print("=" * 40)
        
        users = User.query.all()
        for user in users:
            password = demo_passwords.get(user.username, '(unknown)')
            device = user.last_device_id[:16] + '...' if user.last_device_id else 'None'
            location = user.last_location if user.last_location else 'None'
            
            print(f"\nUser: {user.username}")
            print(f"  Password: {password}")
            print(f"  Phone: {user.phone}")
            print(f"  Last Device: {device}")
            print(f"  Last Location: {location}")
        
        print("\n" + "=" * 40)
        print("Note: First login establishes device/location baseline")
        print("=" * 40 + "\n")


# ============================================================
# APPLICATION ENTRY POINT
# ============================================================

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000, debug=True)
