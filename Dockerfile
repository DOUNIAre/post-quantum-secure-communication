FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake ninja-build git libssl-dev iproute2 tcpdump bc ca-certificates \
    && rm -rf /var/lib/apt/lists/*
# liboqs pinned to the commit used for the reported results
RUN git clone https://github.com/open-quantum-safe/liboqs.git /tmp/liboqs \
 && cd /tmp/liboqs && git checkout f555bd2 \
 && cmake -S . -B build -GNinja -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_INSTALL_PREFIX=/usr/local \
 && cmake --build build -j"$(nproc)" && cmake --build build --target install && ldconfig \
 && rm -rf /tmp/liboqs
RUN pip install --no-cache-dir cryptography fastapi "uvicorn[standard]" httpx pytest pandas matplotlib psutil \
 && pip install --no-cache-dir "git+https://github.com/open-quantum-safe/liboqs-python.git@6cdf588413223ad08a6fd4a0095478863870d55b"
WORKDIR /app
