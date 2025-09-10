from flask_sqlalchemy import SQLAlchemy
from datetime import datetime, date
from security_utils import encryption_manager

db = SQLAlchemy()

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    salt = db.Column(db.String(32), nullable=True, default='')
    full_name = db.Column(db.String(100), nullable=False)
    date_of_birth = db.Column(db.Date, nullable=False)
    phone = db.Column(db.String(20), nullable=False)
    role = db.Column(db.String(20), default='user')
    is_active = db.Column(db.Boolean, default=True)
    failed_login_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    last_login = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    health_records = db.relationship('HealthRecord', backref='user', lazy=True, cascade='all, delete-orphan')
    prescriptions = db.relationship('Prescription', backref='user', lazy=True, cascade='all, delete-orphan')
    doctor_visits = db.relationship('DoctorVisit', backref='user', lazy=True, cascade='all, delete-orphan')
    vaccinations = db.relationship('Vaccination', backref='user', lazy=True, cascade='all, delete-orphan')
    audit_logs = db.relationship('AuditLog', backref='user', lazy=True)

class HealthRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    record_type = db.Column(db.String(50), nullable=False)
    title = db.Column(db.Text, nullable=False)
    description = db.Column(db.Text, nullable=True)
    date_recorded = db.Column(db.Date, nullable=False, default=date.today)
    severity = db.Column(db.String(20), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    def set_title(self, title):
        self.title = encryption_manager.encrypt_data(title)
    
    def get_title(self):
        return encryption_manager.decrypt_data(self.title)
    
    def set_description(self, description):
        self.description = encryption_manager.encrypt_data(description) if description else None
    
    def get_description(self):
        return encryption_manager.decrypt_data(self.description) if self.description else None

class Prescription(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    medication_name = db.Column(db.Text, nullable=False)
    dosage = db.Column(db.Text, nullable=False)
    frequency = db.Column(db.String(50), nullable=False)
    doctor_name = db.Column(db.Text, nullable=False)
    start_date = db.Column(db.Date, nullable=False)
    end_date = db.Column(db.Date, nullable=True)
    notes = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    def set_medication_name(self, name):
        self.medication_name = encryption_manager.encrypt_data(name)
    
    def get_medication_name(self):
        return encryption_manager.decrypt_data(self.medication_name)
    
    def set_dosage(self, dosage):
        self.dosage = encryption_manager.encrypt_data(dosage)
    
    def get_dosage(self):
        return encryption_manager.decrypt_data(self.dosage)
    
    def set_doctor_name(self, name):
        self.doctor_name = encryption_manager.encrypt_data(name)
    
    def get_doctor_name(self):
        return encryption_manager.decrypt_data(self.doctor_name)
    
    def set_notes(self, notes):
        self.notes = encryption_manager.encrypt_data(notes) if notes else None
    
    def get_notes(self):
        return encryption_manager.decrypt_data(self.notes) if self.notes else None

class DoctorVisit(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    doctor_name = db.Column(db.Text, nullable=False)
    specialty = db.Column(db.String(100), nullable=False)
    visit_date = db.Column(db.Date, nullable=False)
    reason = db.Column(db.Text, nullable=False)
    diagnosis = db.Column(db.Text, nullable=True)
    treatment = db.Column(db.Text, nullable=True)
    follow_up_date = db.Column(db.Date, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    def set_doctor_name(self, name):
        self.doctor_name = encryption_manager.encrypt_data(name)
    
    def get_doctor_name(self):
        return encryption_manager.decrypt_data(self.doctor_name)
    
    def set_reason(self, reason):
        self.reason = encryption_manager.encrypt_data(reason)
    
    def get_reason(self):
        return encryption_manager.decrypt_data(self.reason)
    
    def set_diagnosis(self, diagnosis):
        self.diagnosis = encryption_manager.encrypt_data(diagnosis) if diagnosis else None
    
    def get_diagnosis(self):
        return encryption_manager.decrypt_data(self.diagnosis) if self.diagnosis else None
    
    def set_treatment(self, treatment):
        self.treatment = encryption_manager.encrypt_data(treatment) if treatment else None
    
    def get_treatment(self):
        return encryption_manager.decrypt_data(self.treatment) if self.treatment else None

class Vaccination(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    vaccine_name = db.Column(db.Text, nullable=False)
    date_administered = db.Column(db.Date, nullable=False)
    healthcare_provider = db.Column(db.Text, nullable=False)
    lot_number = db.Column(db.String(50), nullable=True)
    next_dose_date = db.Column(db.Date, nullable=True)
    notes = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    def set_vaccine_name(self, name):
        self.vaccine_name = encryption_manager.encrypt_data(name)
    
    def get_vaccine_name(self):
        return encryption_manager.decrypt_data(self.vaccine_name)
    
    def set_healthcare_provider(self, provider):
        self.healthcare_provider = encryption_manager.encrypt_data(provider)
    
    def get_healthcare_provider(self):
        return encryption_manager.decrypt_data(self.healthcare_provider)
    
    def set_notes(self, notes):
        self.notes = encryption_manager.encrypt_data(notes) if notes else None
    
    def get_notes(self):
        return encryption_manager.decrypt_data(self.notes) if self.notes else None

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    action = db.Column(db.String(100), nullable=False)
    resource_type = db.Column(db.String(50), nullable=False)
    resource_id = db.Column(db.Integer, nullable=True)
    details = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
