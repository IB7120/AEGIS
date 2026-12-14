FROM python:3.12-slim

# libpcap lets scapy apply the BPF capture filter in the kernel
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcap0.8 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/agent
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY agent.py .

# Runs as root inside the container so NET_RAW applies; compose drops every other capability
CMD ["python", "-u", "agent.py"]
