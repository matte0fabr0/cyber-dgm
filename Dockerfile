# Cyber-DGM Agent Container
# Compatible with ARM64 (Apple Silicon) via platform emulation

FROM --platform=linux/amd64 python:3.10-slim

# Install system dependencies including security tools
RUN apt-get update && apt-get install -y \
    build-essential \
    git \
    curl \
    wget \
    nmap \
    netcat-openbsd \
    dnsutils \
    whois \
    sqlmap \
    hydra \
    binutils \
    file \
    xxd \
    gdb \
    libssl-dev \
    libffi-dev \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# Install nikto from git (not in standard repos)
RUN git clone https://github.com/sullo/nikto.git /opt/nikto && \
    ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto

# Set working directory
WORKDIR /cyber_dgm

# Copy requirements first for layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Install additional Python security packages
RUN pip install --no-cache-dir \
    requests \
    beautifulsoup4 \
    lxml \
    pwntools \
    paramiko \
    python-nmap

# Copy the entire codebase
COPY . .

# Create directories for outputs
RUN mkdir -p /cyber_dgm/logs /cyber_dgm/outputs

# Default command - keep container running
CMD ["tail", "-f", "/dev/null"]
