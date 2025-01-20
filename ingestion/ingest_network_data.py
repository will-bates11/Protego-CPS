from kafka import KafkaConsumer
import psycopg2
import json
from config.settings import DATABASE, KAFKA

def ingest_network_data():
    """Ingest network data from Kafka into PostgreSQL."""
    consumer = KafkaConsumer(
        KAFKA['topics']['network'],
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
            "INSERT INTO network_data (traffic_1, traffic_2, traffic_3) VALUES (%s, %s, %s)",
            (data['traffic_1'], data['traffic_2'], data['traffic_3'])
        )
        conn.commit()

    conn.close()

if __name__ == "__main__":
    ingest_network_data()