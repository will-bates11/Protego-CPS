# Production Deployment Guide

This guide provides instructions for deploying Protego CPS in a production environment.

## Prerequisites

- Docker and Docker Compose (recommended) OR
- Python 3.8+ with pip
- PostgreSQL 12+ (if not using Docker)
- Apache Kafka 2.8+ (if not using Docker)

## Deployment Options

### Option 1: Docker Compose (Recommended)

The easiest way to deploy the entire stack:

```bash
# Clone the repository
git clone https://github.com/will-bates11/Protego-CPS
cd Protego-CPS

# Copy and configure environment variables
cp .env.example .env
# Edit .env with your production values

# Start all services
docker-compose up -d

# Check service health
docker-compose ps
docker-compose logs protego-cps
```

This will start:
- Zookeeper (Kafka dependency)
- Kafka broker
- PostgreSQL database
- Protego CPS application
- Test data generator (optional)

### Option 2: Manual Deployment

#### 1. Database Setup

```bash
# Create PostgreSQL database
createdb -U postgres cps_data

# Create database user
psql -U postgres -c "CREATE USER cps_user WITH PASSWORD 'secure_password';"

# Run database schema setup
psql -U cps_user -d cps_data -f storage/database_setup.sql
```

#### 2. Kafka Setup

```bash
# Start Zookeeper
bin/zookeeper-server-start.sh config/zookeeper.properties

# Start Kafka
bin/kafka-server-start.sh config/server.properties

# Create topics
bin/kafka-topics.sh --create --topic sensor_data --bootstrap-server localhost:9092
bin/kafka-topics.sh --create --topic network_data --bootstrap-server localhost:9092
bin/kafka-topics.sh --create --topic app_data --bootstrap-server localhost:9092
```

#### 3. Application Setup

```bash
# Install Python dependencies
pip install -r requirements.txt

# Set environment variables
export DB_HOST=localhost
export DB_PORT=5432
export DB_USER=cps_user
export DB_PASSWORD=secure_password
export DB_NAME=cps_data
export DB_MOCK=False
export KAFKA_BOOTSTRAP_SERVERS=localhost:9092
export LOG_LEVEL=INFO

# Create required directories
mkdir -p logs models

# Run health check
python scripts/health_check.py

# Start the application
python scripts/main.py
```

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `DB_HOST` | PostgreSQL host | localhost |
| `DB_PORT` | PostgreSQL port | 5432 |
| `DB_USER` | Database user | cps_user |
| `DB_PASSWORD` | Database password | secure_password |
| `DB_NAME` | Database name | cps_data |
| `DB_MOCK` | Use mock database (True/False) | True |
| `KAFKA_BOOTSTRAP_SERVERS` | Kafka broker addresses (comma-separated) | localhost:9092 |
| `KAFKA_TOPIC_SENSOR` | Sensor data topic | sensor_data |
| `KAFKA_TOPIC_NETWORK` | Network data topic | network_data |
| `KAFKA_TOPIC_APP` | Application data topic | app_data |
| `LOG_FILE` | Log file path | logs/cps_detection.log |
| `LOG_LEVEL` | Logging level (DEBUG/INFO/WARNING/ERROR) | INFO |

## Production Best Practices

### Security

1. **Change default passwords**: Update all default credentials in `.env` file
2. **Use secrets management**: Consider using tools like HashiCorp Vault or AWS Secrets Manager
3. **Enable TLS**: Configure Kafka and PostgreSQL to use TLS/SSL
4. **Network isolation**: Use firewalls and VPCs to isolate services
5. **Least privilege**: Ensure database user has minimal required permissions

### High Availability

1. **Multiple Kafka brokers**: Run at least 3 Kafka brokers for fault tolerance
2. **PostgreSQL replication**: Set up primary-replica configuration
3. **Load balancing**: Use a load balancer for multiple application instances
4. **Health checks**: Configure orchestration tools to use `scripts/health_check.py`

### Monitoring and Logging

1. **Centralized logging**: Forward logs to ELK stack or similar
2. **Metrics collection**: Use Prometheus to collect application metrics
3. **Alerting**: Set up alerts for:
   - High anomaly detection rates
   - Service failures
   - Database connectivity issues
   - Kafka lag

### Scaling

1. **Horizontal scaling**: Run multiple instances of the application
2. **Kafka partitioning**: Increase topic partitions for higher throughput
3. **Database optimization**: Add indexes and tune PostgreSQL for your workload
4. **Model caching**: Consider caching loaded models in memory

## Testing the Deployment

```bash
# Validate setup (checks directories, config, modules)
python scripts/validate_setup.py

# Run health check
python scripts/health_check.py

# Generate test data
python scripts/generate_test_data.py

# Monitor logs
tail -f logs/cps_detection.log

# Check Docker logs (if using Docker)
docker-compose logs -f protego-cps
```

## Troubleshooting

### Application won't start

1. Check logs: `tail -f logs/cps_detection.log`
2. Verify environment variables are set correctly
3. Ensure required directories exist: `logs/` and `models/`
4. Check database connectivity: `psql -h $DB_HOST -U $DB_USER -d $DB_NAME`
5. Verify Kafka is accessible: Check Kafka broker logs

### No data being processed

1. Verify Kafka topics exist and have data
2. Check consumer group lag
3. Ensure data generator is running
4. Verify network connectivity between services

### Models not found

1. Run the training phase first (initial run of main.py)
2. Check `models/` directory permissions
3. Verify sufficient disk space

### High memory usage

1. Reduce Kafka consumer batch size
2. Adjust ML model parameters (e.g., contamination rate)
3. Increase available system memory
4. Consider data sampling for large datasets

## Maintenance

### Backup

```bash
# Backup PostgreSQL database
pg_dump -U cps_user cps_data > backup_$(date +%Y%m%d).sql

# Backup models
tar -czf models_backup_$(date +%Y%m%d).tar.gz models/

# Backup logs
tar -czf logs_backup_$(date +%Y%m%d).tar.gz logs/
```

### Updates

```bash
# Pull latest code
git pull origin main

# Update dependencies
pip install -r requirements.txt --upgrade

# Restart services (Docker)
docker-compose down
docker-compose up -d --build

# Restart services (Manual)
# Stop the application, then restart with:
python scripts/main.py
```

## Support

For issues and questions:
- Check the main [README.md](README.md)
- Review logs in `logs/cps_detection.log`
- Open an issue on GitHub
