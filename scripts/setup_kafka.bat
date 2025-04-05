@echo off
REM Start ZooKeeper
start "ZooKeeper" bin\windows\zookeeper-server-start.bat config\zookeeper.properties
timeout /t 10

REM Start Kafka
start "Kafka" bin\windows\kafka-server-start.bat config\server.properties
timeout /t 10

REM Create topics
bin\windows\kafka-topics.bat --create --bootstrap-server localhost:9092 --replication-factor 1 --partitions 1 --topic sensor_data
bin\windows\kafka-topics.bat --create --bootstrap-server localhost:9092 --replication-factor 1 --partitions 1 --topic network_data
bin\windows\kafka-topics.bat --create --bootstrap-server localhost:9092 --replication-factor 1 --partitions 1 --topic app_data

echo Kafka setup complete!
echo Topics created: sensor_data, network_data, app_data 