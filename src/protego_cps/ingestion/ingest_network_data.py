"""
Network data ingestion module.
"""
import asyncio
from aiokafka import AIOKafkaConsumer
import json
import logging
from protego_cps.config.settings import KAFKA, DATABASE
from protego_cps.storage.mock_database import mock_db

logger = logging.getLogger(__name__)

async def ingest_network_data():
    try:
        consumer = AIOKafkaConsumer(
            KAFKA['topics']['network'],
            bootstrap_servers=KAFKA['bootstrap_servers'][0],
            auto_offset_reset='earliest',
            value_deserializer=lambda x: json.loads(x.decode('utf-8'))
        )

        await consumer.start()
        logger.info("Starting network data ingestion...")
        
        try:
            async for message in consumer:
                data = message.value
                logger.debug(f"Received network data: {data}")
                
                # Store in mock database
                mock_db.insert_network_data(data)
        finally:
            await consumer.stop()
            
    except Exception as e:
        logger.error(f"Error in network data ingestion: {e}")
        raise

if __name__ == "__main__":
    asyncio.run(ingest_network_data())