FROM python:3.12-slim-trixie
ENV PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 MPLCONFIGDIR=/tmp/matplotlib
RUN apt-get update && apt-get install -y --no-install-recommends suricata iptables tcpdump procps \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements-lab.txt .
RUN pip install --no-cache-dir -r requirements-lab.txt
COPY . .
RUN mkdir -p /app/artifacts
CMD ["python", "-m", "lab.service"]
