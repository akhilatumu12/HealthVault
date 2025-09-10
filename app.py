from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, make_response
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, date, timedelta
import os
import secrets
import bcrypt
from models import db, User, HealthRecord, Prescription, DoctorVisit, Vaccination, AuditLog
from security_utils import PasswordValidator, AuditLogger, require_role, require_own_data, encryption_manager
from config import Config
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
import io

app = Flask(__name__)
app.config.from_object(Config)

# Initialize extensions
db.init_app(app)

# FIXED: Correct Flask-Limiter initialization
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"]
)

# Initialize audit logger
with app.app_context():
    audit_logger = AuditLogger(db)

# SOLUTION 2: Global Context Processor - Makes date available to ALL templates
@app.context_processor
def inject_globals():
    """Make common variables available to all templates automatically"""
    return {
        'date': date,
        'datetime': datetime,
        'current_year': datetime.now().year,
        'today': date.today()
    }

# Security Headers Middleware
@app.after_request
def security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com;"
    return response

def create_secure_password_hash(password, salt=None):
    """Create a secure password hash with individual salt"""
    if salt is None:
        salt = bcrypt.gensalt()
    else:
        salt = salt.encode() if isinstance(salt, str) else salt
    
    password_hash = bcrypt.hashpw(password.encode('utf-8'), salt)
    return password_hash.decode('utf-8'), salt.decode('utf-8')

def verify_password(password, hashed_password, salt=None):
    """Verify password against hash - supports both old and new format"""
    if salt and salt != '':
        # New bcrypt method
        try:
            return bcrypt.checkpw(password.encode('utf-8'), hashed_password.encode('utf-8'))
        except:
            # Fallback to old method
            return check_password_hash(hashed_password, password)
    else:
        # Old Werkzeug method for existing users
        return check_password_hash(hashed_password, password)

@app.route('/')
def index():
    if 'user_id' in session:
        user = User.query.get(session['user_id'])
        if user and user.role == 'doctor':
            return redirect(url_for('dashboard_doctor'))
        else:
            return redirect(url_for('dashboard_user'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit("5 per minute")
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        email = request.form['email'].strip().lower()
        password = request.form['password']
        full_name = request.form['full_name'].strip()
        date_of_birth = datetime.strptime(request.form['date_of_birth'], '%Y-%m-%d').date()
        phone = request.form['phone'].strip()
        role = request.form.get('role', 'user')
        
        # Validate password
        password_errors = PasswordValidator.validate_password(password)
        if password_errors:
            for error in password_errors:
                flash(error, 'error')
            return render_template('register.html')
        
        # Check if user already exists
        if User.query.filter_by(username=username).first():
            try:
                audit_logger.log_activity(
                    user_id=None,
                    action='REGISTRATION_ATTEMPT_DUPLICATE_USERNAME',
                    resource_type='USER',
                    details=f"Attempted registration with existing username: {username}"
                )
            except:
                pass
            flash('Username already exists', 'error')
            return render_template('register.html')
        
        if User.query.filter_by(email=email).first():
            flash('Email already registered', 'error')
            return render_template('register.html')
        
        # Create secure password hash
        password_hash, salt = create_secure_password_hash(password)
        
        # Create new user
        user = User(
            username=username,
            email=email,
            password_hash=password_hash,
            full_name=full_name,
            date_of_birth=date_of_birth,
            phone=phone,
            role=role
        )
        
        # Set salt if the field exists
        if hasattr(user, 'salt'):
            user.salt = salt
        
        db.session.add(user)
        db.session.commit()
        
        # Log successful registration
        try:
            audit_logger.log_activity(
                user_id=user.id,
                action='USER_REGISTERED',
                resource_type='USER',
                details=f"User {username} successfully registered with role {role}"
            )
        except:
            pass
        
        flash('Registration successful! Please login.', 'success')
        return redirect(url_for('login'))
    
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        
        user = User.query.filter_by(username=username).first()
        
        if user:
            # Check if account is locked (only for users with new security fields)
            if hasattr(user, 'locked_until') and user.locked_until and user.locked_until > datetime.utcnow():
                flash(f'Account locked until {user.locked_until.strftime("%Y-%m-%d %H:%M:%S")}', 'error')
                return render_template('login.html')
            
            # Support both old and new password verification
            if verify_password(password, user.password_hash, getattr(user, 'salt', None)):
                # Reset failed attempts on successful login
                if hasattr(user, 'failed_login_attempts'):
                    user.failed_login_attempts = 0
                    user.locked_until = None
                if hasattr(user, 'last_login'):
                    user.last_login = datetime.utcnow()
                db.session.commit()
                
                # Create secure session
                session['user_id'] = user.id
                session['role'] = user.role
                session['username'] = user.username
                session['login_time'] = datetime.utcnow().isoformat()
                session.permanent = True
                
                # Log successful login (if audit table exists)
                try:
                    audit_logger.log_activity(
                        user_id=user.id,
                        action='USER_LOGIN_SUCCESS',
                        resource_type='USER',
                        details=f"Successful login for user {username}"
                    )
                except:
                    pass  # Audit logging optional for existing database
                
                if user.role == 'doctor':
                    return redirect(url_for('dashboard_doctor'))
                else:
                    return redirect(url_for('dashboard_user'))
            else:
                # Handle failed login (only if new security fields exist)
                if hasattr(user, 'failed_login_attempts'):
                    user.failed_login_attempts += 1
                    if user.failed_login_attempts >= 5:
                        user.locked_until = datetime.utcnow() + timedelta(minutes=30)
                        flash('Account locked due to too many failed attempts. Try again in 30 minutes.', 'error')
                    else:
                        flash(f'Invalid credentials. {5 - user.failed_login_attempts} attempts remaining.', 'error')
                    db.session.commit()
                else:
                    flash('Invalid username or password', 'error')
        else:
            flash('Invalid username or password', 'error')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    if 'user_id' in session:
        try:
            audit_logger.log_activity(
                user_id=session['user_id'],
                action='USER_LOGOUT',
                resource_type='USER',
                details="User logged out"
            )
        except:
            pass
    session.clear()
    flash('You have been logged out successfully.', 'success')
    return redirect(url_for('login'))

@app.route('/dashboard/user')
def dashboard_user():
    if 'user_id' not in session or session['role'] != 'user':
        return redirect(url_for('login'))
    
    user = User.query.get(session['user_id'])
    if not user:
        return redirect(url_for('login'))
        
    recent_records = HealthRecord.query.filter_by(user_id=user.id).order_by(HealthRecord.created_at.desc()).limit(5).all()
    recent_prescriptions = Prescription.query.filter_by(user_id=user.id).order_by(Prescription.created_at.desc()).limit(3).all()
    upcoming_visits = DoctorVisit.query.filter_by(user_id=user.id).order_by(DoctorVisit.visit_date.desc()).limit(3).all()
    
    return render_template('dashboard_user.html', user=user, recent_records=recent_records, 
                         recent_prescriptions=recent_prescriptions, upcoming_visits=upcoming_visits)

@app.route('/dashboard/doctor')
def dashboard_doctor():
    if 'user_id' not in session or session['role'] != 'doctor':
        return redirect(url_for('login'))
    
    doctor = User.query.get(session['user_id'])
    if not doctor:
        return redirect(url_for('login'))
        
    total_patients = User.query.filter_by(role='user').count()
    recent_visits = DoctorVisit.query.order_by(DoctorVisit.created_at.desc()).limit(10).all()
    
    return render_template('dashboard_doctor.html', doctor=doctor, total_patients=total_patients, recent_visits=recent_visits)

@app.route('/records')
def records():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    user_id = session['user_id']
    records = HealthRecord.query.filter_by(user_id=user_id).order_by(HealthRecord.date_recorded.desc()).all()
    
    # Handle both encrypted and non-encrypted data for display
    for record in records:
        # Add decrypted versions as attributes for template access
        if hasattr(record, 'get_title'):
            try:
                record.decrypted_title = record.get_title()
            except:
                record.decrypted_title = record.title
        else:
            record.decrypted_title = record.title
            
        if hasattr(record, 'get_description'):
            try:
                record.decrypted_description = record.get_description()
            except:
                record.decrypted_description = record.description
        else:
            record.decrypted_description = record.description
    
    # Log the action (optional)
    try:
        audit_logger.log_activity(
            user_id=session['user_id'],
            action='HEALTH_RECORDS_VIEWED',
            resource_type='HEALTH_RECORD',
            details="User viewed health records list"
        )
    except:
        pass
    
    # NO NEED to pass date=date anymore - available globally via context processor
    return render_template('records.html', records=records)

@app.route('/records/add', methods=['POST'])
@limiter.limit("20 per hour")
def add_record():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    record = HealthRecord(
        user_id=session['user_id'],
        record_type=request.form['record_type'],
        title=request.form['title'],
        description=request.form['description'],
        date_recorded=datetime.strptime(request.form['date_recorded'], '%Y-%m-%d').date(),
        severity=request.form.get('severity') if request.form.get('severity') else None
    )
    
    # If encryption methods exist, use them
    if hasattr(record, 'set_title'):
        record.set_title(request.form['title'])
        record.set_description(request.form['description'])
    
    db.session.add(record)
    db.session.commit()
    
    # Log the action
    try:
        audit_logger.log_activity(
            user_id=session['user_id'],
            action='HEALTH_RECORD_CREATED',
            resource_type='HEALTH_RECORD',
            resource_id=record.id,
            details=f"Created {request.form['record_type']} record"
        )
    except:
        pass
    
    flash('Health record added successfully!', 'success')
    return redirect(url_for('records'))

@app.route('/prescriptions')
def prescriptions():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    user_id = session['user_id']
    prescriptions = Prescription.query.filter_by(user_id=user_id).order_by(Prescription.created_at.desc()).all()
    # NO NEED to pass date=date - available globally via context processor
    return render_template('prescriptions.html', prescriptions=prescriptions)

@app.route('/prescriptions/add', methods=['POST'])
@limiter.limit("20 per hour")
def add_prescription():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    end_date = None
    if request.form['end_date']:
        end_date = datetime.strptime(request.form['end_date'], '%Y-%m-%d').date()
    
    prescription = Prescription(
        user_id=session['user_id'],
        medication_name=request.form['medication_name'],
        dosage=request.form['dosage'],
        frequency=request.form['frequency'],
        doctor_name=request.form['doctor_name'],
        start_date=datetime.strptime(request.form['start_date'], '%Y-%m-%d').date(),
        end_date=end_date,
        notes=request.form['notes']
    )
    
    # If encryption methods exist, use them
    if hasattr(prescription, 'set_medication_name'):
        prescription.set_medication_name(request.form['medication_name'])
        prescription.set_dosage(request.form['dosage'])
        prescription.set_doctor_name(request.form['doctor_name'])
        prescription.set_notes(request.form['notes'])
    
    db.session.add(prescription)
    db.session.commit()
    
    flash('Prescription added successfully!', 'success')
    return redirect(url_for('prescriptions'))

@app.route('/visits')
def visits():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    user_id = session['user_id']
    visits = DoctorVisit.query.filter_by(user_id=user_id).order_by(DoctorVisit.visit_date.desc()).all()
    # NO NEED to pass date=date - available globally via context processor
    return render_template('visits.html', visits=visits)

@app.route('/visits/add', methods=['POST'])
@limiter.limit("20 per hour")
def add_visit():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    follow_up_date = None
    if request.form['follow_up_date']:
        follow_up_date = datetime.strptime(request.form['follow_up_date'], '%Y-%m-%d').date()
    
    visit = DoctorVisit(
        user_id=session['user_id'],
        doctor_name=request.form['doctor_name'],
        specialty=request.form['specialty'],
        visit_date=datetime.strptime(request.form['visit_date'], '%Y-%m-%d').date(),
        reason=request.form['reason'],
        diagnosis=request.form['diagnosis'],
        treatment=request.form['treatment'],
        follow_up_date=follow_up_date
    )
    
    # If encryption methods exist, use them
    if hasattr(visit, 'set_doctor_name'):
        visit.set_doctor_name(request.form['doctor_name'])
        visit.set_reason(request.form['reason'])
        visit.set_diagnosis(request.form['diagnosis'])
        visit.set_treatment(request.form['treatment'])
    
    db.session.add(visit)
    db.session.commit()
    
    flash('Doctor visit added successfully!', 'success')
    return redirect(url_for('visits'))

@app.route('/vaccinations')
def vaccinations():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    user_id = session['user_id']
    vaccinations = Vaccination.query.filter_by(user_id=user_id).order_by(Vaccination.date_administered.desc()).all()
    # NO NEED to pass date=date - available globally via context processor
    return render_template('vaccinations.html', vaccinations=vaccinations)

@app.route('/vaccinations/add', methods=['POST'])
@limiter.limit("20 per hour")
def add_vaccination():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    next_dose_date = None
    if request.form['next_dose_date']:
        next_dose_date = datetime.strptime(request.form['next_dose_date'], '%Y-%m-%d').date()
    
    vaccination = Vaccination(
        user_id=session['user_id'],
        vaccine_name=request.form['vaccine_name'],
        date_administered=datetime.strptime(request.form['date_administered'], '%Y-%m-%d').date(),
        healthcare_provider=request.form['healthcare_provider'],
        lot_number=request.form['lot_number'],
        next_dose_date=next_dose_date,
        notes=request.form['notes']
    )
    
    # If encryption methods exist, use them
    if hasattr(vaccination, 'set_vaccine_name'):
        vaccination.set_vaccine_name(request.form['vaccine_name'])
        vaccination.set_healthcare_provider(request.form['healthcare_provider'])
        vaccination.set_notes(request.form['notes'])
    
    db.session.add(vaccination)
    db.session.commit()
    
    flash('Vaccination record added successfully!', 'success')
    return redirect(url_for('vaccinations'))

@app.route('/audit-logs')
def view_audit_logs():
    if 'user_id' not in session or session['role'] != 'doctor':
        return redirect(url_for('login'))
    
    page = request.args.get('page', 1, type=int)
    try:
        logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).paginate(
            page=page, per_page=50, error_out=False
        )
        
        audit_logger.log_activity(
            user_id=session['user_id'],
            action='AUDIT_LOGS_VIEWED',
            resource_type='AUDIT_LOG',
            details="Doctor accessed audit logs"
        )
        
        return render_template('audit_logs.html', logs=logs)
    except:
        flash('Audit logs not available', 'error')
        return redirect(url_for('dashboard_doctor'))

@app.route('/export/pdf')
def export_pdf():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    user = User.query.get(session['user_id'])
    
    # Create PDF
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    styles = getSampleStyleSheet()
    story = []
    
    # Title
    title = Paragraph(f"Health Records for {user.full_name}", styles['Title'])
    story.append(title)
    story.append(Spacer(1, 12))
    
    # User Info
    user_info = Paragraph(f"<b>Date of Birth:</b> {user.date_of_birth}<br/><b>Phone:</b> {user.phone}<br/><b>Email:</b> {user.email}", styles['Normal'])
    story.append(user_info)
    story.append(Spacer(1, 20))
    
    # Health Records
    if user.health_records:
        story.append(Paragraph("Health Records", styles['Heading2']))
        for record in user.health_records:
            # Handle both encrypted and non-encrypted data
            title_text = record.get_title() if hasattr(record, 'get_title') else record.title
            desc_text = record.get_description() if hasattr(record, 'get_description') else record.description
            record_text = f"<b>{title_text}</b> ({record.record_type})<br/>{desc_text}<br/>Date: {record.date_recorded}"
            story.append(Paragraph(record_text, styles['Normal']))
            story.append(Spacer(1, 10))
    
    doc.build(story)
    buffer.seek(0)
    
    response = make_response(buffer.read())
    response.headers['Content-Type'] = 'application/pdf'
    response.headers['Content-Disposition'] = f'attachment; filename=health_records_{user.username}.pdf'
    
    return response

if __name__ == '__main__':
    with app.app_context():
        try:
            db.create_all()
            print("✅ Database tables updated successfully!")
            print(f"📁 Using database: healthvault.db")
        except Exception as e:
            print(f"❌ Database error: {e}")
    
    print("\n" + "="*50)
    print("🏥 HealthVault is starting...")
    print("📍 Your app will be available at:")
    print("   👉 http://127.0.0.1:5000")
    print("   👉 http://localhost:5000") 
    print("="*50 + "\n")
    
    app.run(host='0.0.0.0', port=5000, debug=True)


