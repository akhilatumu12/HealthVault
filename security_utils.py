from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64
import os
import re
import secrets
import hashlib
from datetime import datetime, timedelta
import json
from functools import wraps
from flask import session, request, abort, current_app, flash, redirect, url_for

class EncryptionManager:
    def __init__(self, key=None):
        if key is None:
            key = os.environ.get('HEALTH_DATA_KEY', 'default-key-change-in-production').encode()
        
        # Derive a proper 32-byte key
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b'healthvault_salt',  # In production, use a random salt per user
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(key))
        self.cipher_suite = Fernet(key)
    
    def encrypt_data(self, data):
        """Encrypt sensitive health data"""
        if data is None or data == '':
            return data
        try:
            return self.cipher_suite.encrypt(data.encode()).decode()
        except Exception as e:
            print(f"Encryption error: {e}")
            return data
    
    def decrypt_data(self, encrypted_data):
        """Decrypt sensitive health data"""
        if encrypted_data is None or encrypted_data == '':
            return encrypted_data
        try:
            return self.cipher_suite.decrypt(encrypted_data.encode()).decode()
        except Exception as e:
            print(f"Decryption error: {e}")
            return "[ENCRYPTED_DATA_ERROR]"

class PasswordValidator:
    @staticmethod
    def validate_password(password):
        """Validate password against security policy"""
        errors = []
        
        if len(password) < 12:
            errors.append("Password must be at least 12 characters long")
        
        if not re.search(r"[A-Z]", password):
            errors.append("Password must contain at least one uppercase letter")
        
        if not re.search(r"[a-z]", password):
            errors.append("Password must contain at least one lowercase letter")
        
        if not re.search(r"\d", password):
            errors.append("Password must contain at least one number")
        
        if not re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?]", password):
            errors.append("Password must contain at least one special character")
        
        # Check for common passwords
        common_passwords = ['password123', 'admin123', 'healthvault123', '123456789012']
        if password.lower() in common_passwords:
            errors.append("Password is too common")
        
        return errors

class AuditLogger:
    def __init__(self, db):
        self.db = db
    
    def log_activity(self, user_id, action, resource_type, resource_id=None, 
                    details=None, ip_address=None, user_agent=None):
        """Log user activities for audit trail"""
        try:
            # Import here to avoid circular imports
            from models import AuditLog
            
            audit_log = AuditLog(
                user_id=user_id,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                details=details,
                ip_address=ip_address or (request.remote_addr if request else 'Unknown'),
                user_agent=user_agent or (request.headers.get('User-Agent', '') if request else 'Unknown'),
                timestamp=datetime.utcnow()
            )
            self.db.session.add(audit_log)
            self.db.session.commit()
        except Exception as e:
            print(f"Audit logging error: {e}")

def require_role(required_role):
    """Decorator to enforce role-based access control"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user_id' not in session:
                flash('Please log in to access this page.', 'error')
                abort(401)  # Unauthorized
            
            if session.get('role') != required_role:
                # Log unauthorized access attempt
                try:
                    from models import db
                    audit_logger = AuditLogger(db)
                    audit_logger.log_activity(
                        user_id=session.get('user_id'),
                        action='UNAUTHORIZED_ACCESS_ATTEMPT',
                        resource_type='ENDPOINT',
                        details=f"Attempted to access {f.__name__} without proper role. Required: {required_role}, Has: {session.get('role')}"
                    )
                except:
                    pass
                
                flash('You do not have permission to access this page.', 'error')
                abort(403)  # Forbidden
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator

def require_own_data(f):
    """Decorator to ensure users can only access their own data"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'error')
            abort(401)
        
        # Check if trying to access other user's data
        requested_user_id = request.args.get('user_id') or request.form.get('user_id')
        if requested_user_id and int(requested_user_id) != session['user_id']:
            if session.get('role') != 'doctor':  # Doctors can access patient data
                try:
                    from models import db
                    audit_logger = AuditLogger(db)
                    audit_logger.log_activity(
                        user_id=session.get('user_id'),
                        action='UNAUTHORIZED_DATA_ACCESS_ATTEMPT',
                        resource_type='USER_DATA',
                        details=f"Attempted to access user {requested_user_id} data"
                    )
                except:
                    pass
                
                flash('You can only access your own data.', 'error')
                abort(403)
        
        return f(*args, **kwargs)
    return decorated_function

def require_login(f):
    """Simple decorator to require login"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to access this page.', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# Initialize global instances
encryption_manager = EncryptionManager()
