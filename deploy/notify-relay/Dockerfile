# Optional notification relay container (see compose.notify.yaml).
#
# The build context is ./scripts, so only the relay source is sent to the
# daemon, and the relay stays the single implementation shared with host mode:
#   python3 scripts/notify_relay.py --config configs/notify.toml
#
# The Python base is the one already pinned for the baker, so enabling
# notifications adds no new base image to the supply chain.
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY notify_relay.py /app/notify_relay.py
RUN chmod 0644 /app/notify_relay.py

USER 65532:65532
EXPOSE 9099
ENTRYPOINT ["python3", "/app/notify_relay.py"]
CMD ["--config", "/etc/miragegate/notify.toml"]
