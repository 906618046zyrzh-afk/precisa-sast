FROM python:3.11-slim

LABEL org.opencontainers.image.title="Precisa SAST" \
      org.opencontainers.image.description="Proof-driven near-zero-FP Multi-Language & Mobile (APK/IPA) SAST engine & Web Console"

WORKDIR /opt/precisa

COPY precisa /opt/precisa/precisa
COPY benchmark /opt/precisa/benchmark
COPY README.md LICENSE /opt/precisa/

# Non-root production user
RUN useradd --create-home --shell /bin/bash precisa \
    && mkdir -p /workspace /reports \
    && chown -R precisa:precisa /opt/precisa /reports

USER precisa
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/opt/precisa

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)"

ENTRYPOINT ["python3", "-m", "precisa"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8080", "--root", "/workspace"]
