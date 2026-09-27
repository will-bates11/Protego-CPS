@echo off
REM Starts the detection service and the test data generator in new windows.
REM Prerequisites: Kafka running (scripts\start_kafka.bat), the package
REM installed (pip install .), and the DB_* and MODEL_SIGNING_KEY variables
REM set for a PostgreSQL database (see DEPLOYMENT.md). The in-memory store
REM (DB_MOCK=true) does not work across processes; use "protego-cps demo".
setlocal

if "%MODEL_SIGNING_KEY%"=="" (
    echo MODEL_SIGNING_KEY is not set; see DEPLOYMENT.md.
    exit /b 1
)

protego-cps migrate || exit /b 1
start "Protego CPS detection" protego-cps detect
start "Test data generator" protego-cps-generate --anomaly-rate 0.01 --sources 3

echo Started. Once some data has been ingested, train the models with:
echo   protego-cps train
echo The detection service loads them automatically.
