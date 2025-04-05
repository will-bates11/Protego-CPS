@echo off
echo Starting CPS Detection System...

REM Create necessary directories
if not exist "logs" mkdir logs
if not exist "models" mkdir models

REM Start the main application
start "CPS Detection" python scripts/main.py

REM Start the test data generator
start "Test Data Generator" python scripts/generate_test_data.py

echo System started! Check the logs directory for output. 