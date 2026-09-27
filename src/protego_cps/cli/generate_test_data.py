"""
Script to generate and send test data to Kafka topics.
"""
import asyncio
import json
import logging
import random
import sys

from aiokafka import AIOKafkaProducer
from aiokafka.errors import KafkaError

from protego_cps.config.settings import LOGGING, KAFKA
from protego_cps.logging_setup import configure_logging

logger = logging.getLogger(__name__)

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
    
    try:
        await producer.start()
        logger.info("Sending test data to Kafka topics")
        while True:
            # Send sensor data
            sensor_data = await generate_sensor_data()
            await producer.send(KAFKA['topics']['sensor'], sensor_data)
            logger.debug("Sent sensor data: %s", sensor_data)

            # Send network data
            network_data = await generate_network_data()
            await producer.send(KAFKA['topics']['network'], network_data)
            logger.debug("Sent network data: %s", network_data)

            # Send application data
            app_data = await generate_application_data()
            await producer.send(KAFKA['topics']['application'], app_data)
            logger.debug("Sent application data: %s", app_data)

            await asyncio.sleep(1)  # Wait 1 second between sends

    finally:
        await producer.stop()

def main():
    """Console entry point. Sends test data until interrupted."""
    try:
        configure_logging(LOGGING["log_level"], None)
    except ValueError as e:
        print(f"Logging configuration error: {e}", file=sys.stderr)
        return 1
    try:
        asyncio.run(send_test_data())
    except KeyboardInterrupt:
        logger.info("Stopping test data generation")
    except KafkaError as e:
        logger.error("Kafka error: %s", e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
