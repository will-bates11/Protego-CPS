@echo off
REM Starts the Kafka broker prepared by setup_kafka.ps1 and creates the topics.
REM Usage: scripts\start_kafka.bat [kafka-directory]
setlocal EnableExtensions

set "KAFKA_HOME=%~1"
if "%KAFKA_HOME%"=="" set "KAFKA_HOME=%~dp0..\kafka"
set "BIN=%KAFKA_HOME%\bin\windows"

if not exist "%BIN%\kafka-server-start.bat" (
    echo Kafka not found in "%KAFKA_HOME%".
    echo Run first: powershell -ExecutionPolicy Bypass -File "%~dp0setup_kafka.ps1"
    exit /b 1
)

start "Kafka" "%BIN%\kafka-server-start.bat" "%KAFKA_HOME%\config\server.properties"

echo Waiting for Kafka on localhost:9092 ...
set /a tries=0
:wait
timeout /t 2 /nobreak >nul
call "%BIN%\kafka-topics.bat" --bootstrap-server localhost:9092 --list >nul 2>&1
if not errorlevel 1 goto ready
set /a tries+=1
if %tries% lss 45 goto wait
echo Kafka did not become ready within 90 seconds; check the "Kafka" window.
exit /b 1

:ready
for %%t in (sensor_data network_data app_data) do (
    call "%BIN%\kafka-topics.bat" --bootstrap-server localhost:9092 --create --if-not-exists --topic %%t --partitions 1 --replication-factor 1
    if errorlevel 1 exit /b 1
)
echo Kafka is running and the topics exist.
