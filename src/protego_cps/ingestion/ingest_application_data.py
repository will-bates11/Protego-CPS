"""
Application data ingestion module.
"""
import asyncio
from aiokafka import AIOKafkaConsumer
import json
import logging
from protego_cps.config.settings import KAFKA, DATABASE
from protego_cps.storage.mock_database import mock_db

logger = logging.getLogger(__name__)

async def ingest_application_data():
    try:
        consumer = AIOKafkaConsumer(
            KAFKA['topics']['application'],
            bootstrap_servers=KAFKA['bootstrap_servers'][0],
            auto_offset_reset='earliest',
            value_deserializer=lambda x: json.loads(x.decode('utf-8'))
        )

        await consumer.start()
        logger.info("Starting application data ingestion...")
        
        try:
            async for message in consumer:
                data = message.value
                logger.debug(f"Received application data: {data}")
                
                # Store in mock database
                mock_db.insert_application_data(data)
        finally:
            await consumer.stop()
            
    except Exception as e:
        logger.error(f"Error in application data ingestion: {e}")
        raise

if __name__ == "__main__":
    asyncio.run(ingest_application_data())