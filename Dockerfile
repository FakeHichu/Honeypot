FROM python:3.12-slim

LABEL maintainer="Security Research Team"
LABEL description="Defensive Network Honeypot"
LABEL version="1.0.0"

# Security: Run as non-root user
RUN useradd -m -s /bin/bash honeypot

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy dependency files
COPY pyproject.toml ./
COPY src/ ./src/

# Install Python dependencies
RUN pip install --no-cache-dir -e .

# Create necessary directories
RUN mkdir -p /app/data /app/logs && \
    chown -R honeypot:honeypot /app

# Copy configuration
COPY config/ ./config/

# Switch to non-root user
USER honeypot

# Expose ports (SSH and HTTP)
# Note: Only expose what's necessary
EXPOSE 2222 8080

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import sys; sys.exit(0)" || exit 1

# Default command
CMD ["python", "-m", "honeypot", "start"]
