FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# libpcap lets scapy apply the BPF capture filter in the kernel
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcap0.8 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /srv/agent
# Every package pinned to a hash; see hub/Dockerfile
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY agent.py .

# Runs as root inside the container so NET_RAW applies; compose drops every other capability
CMD ["python", "-u", "agent.py"]
