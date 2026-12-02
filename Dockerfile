# Build on x86_64 (c2patool publishes Linux x86_64 binaries only):  docker build --platform linux/amd64 -t abouit-ai-audit .
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates openssl ffmpeg \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Pinned official c2patool, SHA-256 checked (see deploy/install_c2patool.sh)
COPY deploy/install_c2patool.sh deploy/install_c2patool.sh
RUN bash deploy/install_c2patool.sh

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Official C2PA signer + TSA trust lists into /app/config (beside the settings file c2patool is run with),
# then prove they load: a genuine signed AI sample must read TRUSTED with its AI assertion.
RUN python audit.py init-trust && bash deploy/trust_selfcheck.sh python

ENTRYPOINT ["python", "audit.py"]
