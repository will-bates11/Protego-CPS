#!/usr/bin/env python3
"""
Validation script to check if the setup is correct before running the application.
Run this before starting the application to catch configuration issues early.
"""
import os
import sys

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def validate_directories():
    """Check if required directories exist."""
    required_dirs = ['logs', 'models', 'config', 'detection', 'ingestion', 'processing', 'scripts', 'storage']
    missing = []
    
    for directory in required_dirs:
        if not os.path.exists(directory):
            missing.append(directory)
    
    if missing:
        print(f"❌ Missing directories: {', '.join(missing)}")
        return False
    
    print("✅ All required directories exist")
    return True


def validate_configuration():
    """Check if configuration can be loaded."""
    try:
        from config.settings import DATABASE, KAFKA, LOGGING
        
        # Check required keys
        required_db = ['host', 'port', 'user', 'password', 'db_name', 'mock']
        required_kafka = ['bootstrap_servers', 'topics']
        required_logging = ['log_file', 'log_level']
        
        for key in required_db:
            if key not in DATABASE:
                print(f"❌ Missing DATABASE configuration: {key}")
                return False
        
        for key in required_kafka:
            if key not in KAFKA:
                print(f"❌ Missing KAFKA configuration: {key}")
                return False
        
        for key in required_logging:
            if key not in LOGGING:
                print(f"❌ Missing LOGGING configuration: {key}")
                return False
        
        print("✅ Configuration loaded successfully")
        print(f"   - Database mode: {'Mock' if DATABASE['mock'] else 'PostgreSQL'}")
        print(f"   - Kafka servers: {KAFKA['bootstrap_servers']}")
        print(f"   - Log level: {LOGGING['log_level']}")
        return True
        
    except Exception as e:
        print(f"❌ Configuration error: {e}")
        return False


def validate_python_files():
    """Check if key Python files exist and are importable."""
    key_modules = [
        'config.settings',
        'detection.anomaly_detection',
        'detection.correlation',
        'ingestion.ingest_sensor_data',
        'processing.preprocessing',
        'processing.feature_extraction',
        'storage.mock_database'
    ]
    
    failed = []
    for module in key_modules:
        try:
            __import__(module)
        except Exception as e:
            failed.append(f"{module}: {e}")
    
    if failed:
        print(f"❌ Failed to import modules:")
        for failure in failed:
            print(f"   - {failure}")
        return False
    
    print(f"✅ All {len(key_modules)} key modules are importable")
    return True


def validate_write_permissions():
    """Check if we can write to logs directory."""
    logs_dir = 'logs'
    test_file = os.path.join(logs_dir, '.write_test')
    
    try:
        with open(test_file, 'w') as f:
            f.write('test')
        os.remove(test_file)
        print("✅ Write permissions verified for logs directory")
        return True
    except Exception as e:
        print(f"❌ Cannot write to logs directory: {e}")
        return False


def main():
    """Run all validations."""
    print("="*60)
    print("Protego CPS Setup Validation")
    print("="*60)
    print()
    
    results = []
    
    print("1. Checking directories...")
    results.append(validate_directories())
    print()
    
    print("2. Validating configuration...")
    results.append(validate_configuration())
    print()
    
    print("3. Checking Python modules...")
    results.append(validate_python_files())
    print()
    
    print("4. Verifying write permissions...")
    results.append(validate_write_permissions())
    print()
    
    print("="*60)
    if all(results):
        print("✅ ALL CHECKS PASSED - Ready to run!")
        print("="*60)
        print()
        print("To start the application:")
        print("  python scripts/main.py")
        print()
        print("To generate test data:")
        print("  python scripts/generate_test_data.py")
        print()
        return 0
    else:
        print("❌ VALIDATION FAILED - Please fix the issues above")
        print("="*60)
        return 1


if __name__ == "__main__":
    sys.exit(main())
