# Optional downstream WAF/firewall sync container (see compose.waf-sync.yaml).
#
# Reuses the exact same pinned Python base image as the baker and notify-relay,
# adding no new base image to the supply chain. Intended for API targets
# (cloudflare, crowdsec, webhook); for host nftables or /etc/nginx files, run
# scripts/waf_sync.py on the host via deploy/miragegate-waf-sync.timer instead.
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY waf_sync.py /app/waf_sync.py
RUN chmod 0644 /app/waf_sync.py

USER 65532:65532
ENTRYPOINT ["python3", "/app/waf_sync.py"]
CMD ["--config", "/etc/miragegate/waf-sync.toml", "--interval", "60"]
