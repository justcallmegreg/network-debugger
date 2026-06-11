# Builder: compile a self-contained binary with PyInstaller for the target arch
FROM python:3.12-slim AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends binutils \
    && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir . pyinstaller \
    && pyinstaller --onefile --name netdiag --paths src src/netdiag/__main__.py

# Runtime: slim image carrying just the binary.
# Base must match the builder's glibc: python:3.12-slim tracks Debian trixie,
# so the PyInstaller binary links against trixie's glibc and needs a trixie runtime.
FROM debian:trixie-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/dist/netdiag /usr/local/bin/netdiag
ENTRYPOINT ["/usr/local/bin/netdiag"]
CMD ["capabilities"]
