@echo off
REM Creates or upgrades the database schema. Set the DB_* environment
REM variables first (see DEPLOYMENT.md) and install the package.
echo Applying database migrations...
protego-cps migrate
if errorlevel 1 exit /b 1
echo Database setup complete!
