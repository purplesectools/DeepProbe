FROM python:3.11-slim-bookworm

WORKDIR /app

# Build tools for yara-python / capstone wheels on platforms without prebuilt wheels;
# libsnappy for AVML-compressed Linux images.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential libsnappy1v5 \
    && rm -rf /var/lib/apt/lists/*

# Volatility 3 is installed from PyPI at the exact version DeepProbe is tested against
# (pinned in requirements.txt).  Do not install it from git HEAD: plugin names and
# output columns change between releases.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN mkdir -p memory out iocs

# Run as an unprivileged user.
RUN useradd --create-home --uid 1000 deepprobe && chown -R deepprobe /app \
    && mkdir -p /home/deepprobe/.cache/volatility3 && chown -R deepprobe /home/deepprobe/.cache
USER deepprobe

EXPOSE 8501

# Volatility downloads Windows symbol tables (PDBs) from Microsoft on first use of each
# kernel build and caches them in /home/deepprobe/.cache/volatility3 (a named volume in
# docker-compose.yml, so each kernel is downloaded only once).  For air-gapped use, pre-populate the symbol cache or mount a symbols
# folder and pass  --vol-arg=-s --vol-arg=/symbols  to the runner.
ENV DEEPPROBE_JOBS=3

# XSRF protection stays on (Streamlit default).  Bind to 127.0.0.1 on the host side (see
# docker-compose.yml / README); do not publish this port on a shared network.
CMD ["streamlit", "run", "app.py", "--server.port", "8501", "--server.address", "0.0.0.0"]
