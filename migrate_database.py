import sqlite3
from datetime import datetime
import secrets

def migrate_existing_database():
    """Migrate existing healthvault.db to support security features"""
    conn = sqlite3.connect('healthvault.db')
    cursor = conn.cursor()
    
    try:
        print("Starting database migration...")
        
        # Add new columns to User table
        new_user_columns = [
            "ALTER TABLE user ADD COLUMN salt TEXT DEFAULT ''",
            "ALTER TABLE user ADD COLUMN is_active BOOLEAN DEFAULT 1",
            "ALTER TABLE user ADD COLUMN failed_login_attempts INTEGER DEFAULT 0",
            "ALTER TABLE user ADD COLUMN locked_until DATETIME",
            "ALTER TABLE user ADD COLUMN last_login DATETIME",
            "ALTER TABLE user ADD COLUMN updated_at DATETIME"
        ]
        
        for column_sql in new_user_columns:
            try:
                cursor.execute(column_sql)
                print(f"✅ Added column: {column_sql.split('ADD COLUMN')[1].split()[0]}")
            except sqlite3.OperationalError as e:
                if "duplicate column name" in str(e):
                    print(f"⚠️  Column already exists: {column_sql.split('ADD COLUMN')[1].split()[0]}")
                else:
                    print(f"❌ Error adding column: {e}")
        
        # Add updated_at column to other tables
        tables_to_update = ['health_record', 'prescription', 'doctor_visit', 'vaccination']
        for table in tables_to_update:
            try:
                cursor.execute(f"ALTER TABLE {table} ADD COLUMN updated_at DATETIME")
                print(f"✅ Added updated_at to {table}")
            except sqlite3.OperationalError as e:
                if "duplicate column name" in str(e):
                    print(f"⚠️  updated_at already exists in {table}")
                else:
                    print(f"❌ Error: {e}")
        
        # Create audit_log table
        create_audit_table = """
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            resource_type TEXT NOT NULL,
            resource_id INTEGER,
            details TEXT,
            ip_address TEXT,
            user_agent TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES user(id)
        )
        """
        cursor.execute(create_audit_table)
        print("✅ Created audit_log table")
        
        # Update existing users with default salt values
        cursor.execute("SELECT id, username FROM user WHERE salt = '' OR salt IS NULL")
        users_without_salt = cursor.fetchall()
        
        for user_id, username in users_without_salt:
            default_salt = secrets.token_hex(16)
            cursor.execute("UPDATE user SET salt = ? WHERE id = ?", (default_salt, user_id))
            print(f"✅ Added default salt for user: {username}")
        
        conn.commit()
        print("\n🎉 Database migration completed successfully!")
        print("\n⚠️  IMPORTANT NOTES:")
        print("1. Existing passwords will still work")
        print("2. Users will be prompted to update passwords on next login")
        print("3. New security features are now active")
        print("4. Backup your database before running the app")
        
    except Exception as e:
        print(f"❌ Migration failed: {e}")
        conn.rollback()
    finally:
        conn.close()

if __name__ == "__main__":
    # Backup existing database first
    import shutil
    try:
        shutil.copy('healthvault.db', 'healthvault_backup.db')
        print("✅ Database backed up to healthvault_backup.db")
    except:
        print("⚠️  Could not create backup")
    
    migrate_existing_database()
