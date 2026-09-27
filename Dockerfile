# Use Python 3.12 as base image
FROM python:3.12-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    libpq-dev \
    postgresql-client \
    && rm -rf /var/lib/apt/lists/*

# Copy application code
COPY . .

# Install the application and its dependencies
RUN pip install --no-cache-dir .

# Create necessary directories
RUN mkdir -p logs models

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV DB_MOCK=True

# Expose port for health checks (if needed)
EXPOSE 8000

# Run the application
CMD ["protego-cps"]
