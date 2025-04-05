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
