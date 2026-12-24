@echo off
REM Starts the detection service and the test data generator in new windows.
REM Prerequisites: Kafka running (scripts\start_kafka.bat), the package
REM installed (pip install .), the DB_* variables set for a PostgreSQL
REM database, and MODEL_TRUSTED_KEYS_FILE naming the public keys from
REM "protego-cps keygen" (see DEPLOYMENT.md). The in-memory store
REM (DB_MOCK=true) does not work across processes; use "protego-cps demo".
REM GENERATOR_ANOMALY_RATE is the share of injected anomalies (0.01 when not
REM set); set it to 0 until the first training, which needs normal data.
setlocal

if "%MODEL_TRUSTED_KEYS_FILE%"=="" (
    echo MODEL_TRUSTED_KEYS_FILE is not set; see DEPLOYMENT.md.
    exit /b 1
)

if "%GENERATOR_ANOMALY_RATE%"=="" set GENERATOR_ANOMALY_RATE=0.01

protego-cps migrate || exit /b 1
start "Protego CPS detection" protego-cps detect
start "Test data generator" protego-cps-generate --anomaly-rate %GENERATOR_ANOMALY_RATE% --sources 3

echo Started. Once some data has been ingested, train the models with the
echo private key, in a shell without MODEL_TRUSTED_KEYS_FILE:
echo   set MODEL_SIGNING_KEY_FILE=keys\model_signing_key.pem
echo   protego-cps train
echo The detection service loads them automatically.
