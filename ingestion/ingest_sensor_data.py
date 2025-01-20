from kafka import KafkaConsumer
import psycopg2
import json
from config.settings import DATABASE, KAFKA

def ingest_sensor_data():
    """Ingest sensor data from Kafka into PostgreSQL."""
    consumer = KafkaConsumer(
        KAFKA['topics']['sensor'],
        bootstrap_servers=KAFKA['bootstrap_servers'],
        value_deserializer=lambda x: json.loads(x.decode('utf-8'))
    )

    conn = psycopg2.connect(
        host=DATABASE['host'],
        port=DATABASE['port'],
        user=DATABASE['user'],
        password=DATABASE['password'],
        dbname=DATABASE['db_name']
    )
    cursor = conn.cursor()

    for message in consumer:
        data = message.value
        cursor.execute(
            "INSERT INTO sensor_data (sensor_1, sensor_2, sensor_3) VALUES (%s, %s, %s)",
            (data['sensor_1'], data['sensor_2'], data['sensor_3'])
        )
        conn.commit()

    conn.close()

if __name__ == "__main__":
    ingest_sensor_data()