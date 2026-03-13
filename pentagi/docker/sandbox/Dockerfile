# PentAGI Payload Sandbox
# Isolated testing environment for payload validation

FROM ubuntu:22.04

LABEL maintainer="PentAGI Enterprise"
LABEL description="Isolated sandbox for payload testing"

# Prevent interactive prompts during build
ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=UTC

# Install base dependencies
RUN apt-get update && apt-get install -y \
    # Core utilities
    curl \
    wget \
    netcat \
    net-tools \
    iputils-ping \
    dnsutils \
    tcpdump \
    # Programming languages
    python3 \
    python3-pip \
    perl \
    ruby \
    php \
    # Shells
    bash \
    zsh \
    # Monitoring tools
    procps \
    htop \
    strace \
    ltrace \
    # Network monitoring
    nmap \
    # Process monitoring
    auditd \
    # File monitoring
    inotify-tools \
    # System libraries
    libssl-dev \
    libffi-dev \
    # Docker client (for container management)
    docker.io \
    # Cleanup
    && rm -rf /var/lib/apt/lists/*

# Install Python packages for analysis
RUN pip3 install --no-cache-dir \
    psutil \
    scapy \
    pycryptodome \
    requests

# Create sandbox user (non-root)
RUN useradd -m -s /bin/bash sandbox && \
    usermod -aG docker sandbox

# Create directories
RUN mkdir -p /app/{payloads,results,logs,scripts} && \
    chown -R sandbox:sandbox /app

# Copy sandbox scripts
COPY scripts/ /app/scripts/
RUN chmod +x /app/scripts/*.sh

# Copy monitoring daemon
COPY monitor.py /app/
RUN chmod +x /app/monitor.py

# Set up audit rules for process monitoring
COPY audit.rules /etc/audit/rules.d/sandbox.rules

# Configure network restrictions
COPY iptables-rules.sh /app/scripts/
RUN chmod +x /app/scripts/iptables-rules.sh

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD pgrep -f monitor.py || exit 1

# Switch to sandbox user
USER sandbox
WORKDIR /app

# Expose monitoring port
EXPOSE 9000

# Start monitoring daemon
CMD ["python3", "/app/monitor.py"]
