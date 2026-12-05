FROM python:3.13-slim-trixie AS deterministic
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

FROM deterministic AS slm
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake git && rm -rf /var/lib/apt/lists/*
RUN git clone --depth=1 https://github.com/ggerganov/llama.cpp /tmp/llama.cpp && \
    cmake -S /tmp/llama.cpp -B /tmp/llama.cpp/build -DGGML_NATIVE=OFF && \
    cmake --build /tmp/llama.cpp/build -j"$(nproc)" && \
    cp /tmp/llama.cpp/build/bin/llama-cli /usr/local/bin/llama-cli
