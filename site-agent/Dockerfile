FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d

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
