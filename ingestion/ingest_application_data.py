from kafka import KafkaConsumer
import psycopg2
import json
from config.settings import DATABASE, KAFKA

def ingest_application_data():
    """Ingest application data from Kafka into PostgreSQL."""
    consumer = KafkaConsumer(
        KAFKA['topics']['application'],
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
            "INSERT INTO application_data (log_1, log_2) VALUES (%s, %s)",
            (data['log_1'], data['log_2'])
        )
        conn.commit()

    conn.close()

if __name__ == "__main__":
    ingest_application_data()