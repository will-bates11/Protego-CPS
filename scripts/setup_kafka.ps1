# Download Kafka
$kafkaUrl = "https://downloads.apache.org/kafka/3.6.1/kafka_2.13-3.6.1.tgz"
$kafkaDir = "kafka"
$downloadPath = "kafka.tgz"

Write-Host "Downloading Kafka..."
Invoke-WebRequest -Uri $kafkaUrl -OutFile $downloadPath

# Extract Kafka
Write-Host "Extracting Kafka..."
Expand-Archive -Path $downloadPath -DestinationPath .
Rename-Item -Path "kafka_2.13-3.6.1" -NewName "kafka"
Remove-Item $downloadPath

# Create startup script
$startScript = @"
@echo off
cd kafka\bin\windows

REM Start ZooKeeper
start "ZooKeeper" zookeeper-server-start.bat ..\..\config\zookeeper.properties
timeout /t 10

REM Start Kafka
start "Kafka" kafka-server-start.bat ..\..\config\server.properties
timeout /t 10

REM Create topics
kafka-topics.bat --create --bootstrap-server localhost:9092 --replication-factor 1 --partitions 1 --topic sensor_data
kafka-topics.bat --create --bootstrap-server localhost:9092 --replication-factor 1 --partitions 1 --topic network_data
kafka-topics.bat --create --bootstrap-server localhost:9092 --replication-factor 1 --partitions 1 --topic app_data

echo Kafka setup complete!
"@

$startScript | Out-File -FilePath "start_kafka.bat" -Encoding ASCII

Write-Host "Kafka setup complete! Run start_kafka.bat to start Kafka and create topics." 