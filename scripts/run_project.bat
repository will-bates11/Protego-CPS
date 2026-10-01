@echo off
REM Starts the detection service and the test data generator in new windows.
REM Prerequisites: Kafka running (scripts\start_kafka.bat), the package
REM installed (pip install .), the DB_* variables set for a PostgreSQL
REM database, and MODEL_TRUSTED_KEYS_FILE naming the public keys from
REM "protego-cps keygen" (see DEPLOYMENT.md). The in-memory store
REM (DB_MOCK=true) does not work across processes; use "protego-cps demo".
setlocal

if "%MODEL_TRUSTED_KEYS_FILE%"=="" (
    echo MODEL_TRUSTED_KEYS_FILE is not set; see DEPLOYMENT.md.
    exit /b 1
)

protego-cps migrate || exit /b 1
start "Protego CPS detection" protego-cps detect
start "Test data generator" protego-cps-generate --anomaly-rate 0.01 --sources 3

echo Started. Once some data has been ingested, train the models with the
echo private key, in a shell without MODEL_TRUSTED_KEYS_FILE:
echo   set MODEL_SIGNING_KEY_FILE=keys\model_signing_key.pem
echo   protego-cps train
echo The detection service loads them automatically.
