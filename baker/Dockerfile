# syntax=docker/dockerfile:1
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS deterministic
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY bake.py ledger_schema.json grammar.gbnf ./
COPY templates ./templates
RUN chmod -R a+rX /app
USER 10002:10002

# slm target: build llama.cpp once at image build time. Model weights are never
# baked into the image; they are mounted :ro from the host at run time.
FROM deterministic AS slm-builder
USER root
# Pinned release tag: reproducible builds, no moving HEAD supply chain.
ARG LLAMA_CPP_REF=b13044
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential cmake git ca-certificates && \
    rm -rf /var/lib/apt/lists/*
RUN git clone --depth=1 --branch "${LLAMA_CPP_REF}" https://github.com/ggerganov/llama.cpp /tmp/llama.cpp && \
    cmake -S /tmp/llama.cpp -B /tmp/llama.cpp/build \
        -DGGML_NATIVE=OFF -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_SHARED_LIBS=OFF -DLLAMA_CURL=OFF && \
    cmake --build /tmp/llama.cpp/build --target llama-cli -j"$(nproc)"
USER 10002:10002

FROM deterministic AS slm
COPY --from=slm-builder /tmp/llama.cpp/build/bin/llama-cli /usr/local/bin/llama-cli
