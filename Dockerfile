# Multi-stage Linux build for Google Cloud Run:
# Stage 1 compiles OpenFHE v1.6.1 (BSD-2-Clause) + Hardened HAL CF13 (libckks_hal.so) with OpenSSL 3
# Stage 2 runs a slim Python 3.12 + FastAPI + Uvicorn container serving CKKS-HAL-SSO

FROM debian:bookworm-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    ninja-build \
    git \
    ca-certificates \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Build & install OpenFHE v1.6.1 natively for Linux
RUN git clone --depth 1 --branch v1.6.1 https://github.com/openfheorg/openfhe-development.git /src/openfhe \
    && cmake -G Ninja -S /src/openfhe -B /src/openfhe_build \
       -DCMAKE_BUILD_TYPE=Release \
       -DCMAKE_INSTALL_PREFIX=/opt/openfhe \
       -DBUILD_UNITTESTS=OFF \
       -DBUILD_EXAMPLES=OFF \
       -DBUILD_BENCHMARKS=OFF \
       -DBUILD_EXTRAS=OFF \
       -DWITH_OPENMP=OFF \
       -DNATIVE_SIZE=64 \
       -DBUILD_SHARED=ON \
    && cmake --build /src/openfhe_build -j"$(nproc)" \
    && cmake --install /src/openfhe_build

# Build libckks_hal.so + run C++ security test suite during image build
COPY engine /src/engine
RUN cmake -G Ninja -S /src/engine -B /src/engine/build \
      -DCMAKE_BUILD_TYPE=Release \
      -DOPENFHE_ROOT=/opt/openfhe \
    && cmake --build /src/engine/build -j"$(nproc)" \
    && LD_LIBRARY_PATH=/opt/openfhe/lib:/src/engine/build /src/engine/build/ckks_hal_test

# ---- Stage 2: Minimal Runtime Image ----
FROM python:3.12-slim-bookworm AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 \
    libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /opt/openfhe/lib /opt/openfhe/lib
COPY --from=builder /src/engine/build/libckks_hal.so /app/engine/build/libckks_hal.so
COPY webapp /app/webapp
COPY client_agent /app/client_agent

ENV LD_LIBRARY_PATH=/opt/openfhe/lib:/app/engine/build
ENV PORT=8080

RUN pip install --no-cache-dir -r /app/webapp/requirements.txt

WORKDIR /app/webapp
EXPOSE 8080

CMD ["sh", "-c", "uvicorn app:app --host 0.0.0.0 --port ${PORT:-8080}"]
