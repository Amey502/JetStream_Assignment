FROM python:3.12-slim

RUN groupadd --gid 1000 agent \
    && useradd --uid 1000 --gid 1000 --create-home --shell /bin/sh agent \
    && mkdir -p /opt/agentbox /workspace \
    && chown root:root /opt/agentbox \
    && chmod 0555 /opt/agentbox \
    && chown agent:agent /workspace \
    && chmod 0755 /workspace

COPY src/agentbox/fs_helper.py /opt/agentbox/fs_helper.py
RUN chown root:root /opt/agentbox/fs_helper.py \
    && chmod 0555 /opt/agentbox/fs_helper.py

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONNOUSERSITE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    PATH=/usr/local/bin:/usr/bin:/bin

WORKDIR /workspace
USER agent:agent

CMD ["python3", "-c", "import signal, sys, time; signal.signal(signal.SIGTERM, lambda *a: sys.exit(0)); time.sleep(86400)"]
