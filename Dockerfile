FROM python:3.12-slim

# Install system dependencies required for scapy and networking tools
RUN apt-get update && apt-get install -y \
    tcpdump \
    libpcap-dev \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Install uv for package management
RUN pip install --no-cache-dir uv

# Create app directory
WORKDIR /app

# Copy dependency files
COPY pyproject.toml uv.lock ./

# Install Python dependencies using uv
RUN uv sync --frozen

# Copy application files
COPY . .

# Create directory for database persistence
RUN mkdir -p /data

# Expose the web interface port
EXPOSE 5001

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV DB_PATH=/data/scans.db

# The container needs NET_ADMIN capability to perform ARP scanning
# This is configured in docker-compose.yml

# Run the application with uv
CMD ["uv", "run", "app.py"]
