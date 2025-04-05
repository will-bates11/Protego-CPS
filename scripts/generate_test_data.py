"""
Script to generate and send test data to Kafka topics.
"""
import asyncio
from aiokafka import AIOKafkaProducer
import json
import random
import time
from config.settings import KAFKA

async def generate_sensor_data():
    return {
        'sensor_1': random.uniform(0, 100),
        'sensor_2': random.uniform(0, 100),
        'sensor_3': random.uniform(0, 100)
    }

async def generate_network_data():
    return {
        'traffic_1': random.uniform(0, 1000),
        'traffic_2': random.uniform(0, 1000),
        'traffic_3': random.uniform(0, 1000)
    }

async def generate_application_data():
    return {
        'log_1': random.uniform(0, 10),
        'log_2': random.uniform(0, 10)
    }

async def send_test_data():
    producer = AIOKafkaProducer(
        bootstrap_servers=KAFKA['bootstrap_servers'][0],
        value_serializer=lambda x: json.dumps(x).encode('utf-8')
    )
    
    await producer.start()
    print("Sending test data to Kafka topics...")
    
    try:
        while True:
            # Send sensor data
            sensor_data = await generate_sensor_data()
            await producer.send(KAFKA['topics']['sensor'], sensor_data)
            print(f"Sent sensor data: {sensor_data}")

            # Send network data
            network_data = await generate_network_data()
            await producer.send(KAFKA['topics']['network'], network_data)
            print(f"Sent network data: {network_data}")

            # Send application data
            app_data = await generate_application_data()
            await producer.send(KAFKA['topics']['application'], app_data)
            print(f"Sent application data: {app_data}")

            await asyncio.sleep(1)  # Wait 1 second between sends

    except KeyboardInterrupt:
        print("\nStopping test data generation...")
    finally:
        await producer.stop()

if __name__ == "__main__":
    asyncio.run(send_test_data()) 