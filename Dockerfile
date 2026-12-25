FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m venv /opt/aegis && /opt/aegis/bin/pip install --no-cache-dir .

FROM python:3.13-slim
# File capabilities let the unprivileged user run nft when NET_ADMIN is granted.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables libcap2-bin \
 && setcap cap_net_admin+ep /usr/sbin/nft \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home /var/lib/aegis aegis \
 && install -d -o aegis -g aegis -m 700 /var/lib/aegis
COPY --from=build /opt/aegis /opt/aegis
ENV PATH="/opt/aegis/bin:$PATH" PYTHONUNBUFFERED=1
USER aegis
VOLUME /var/lib/aegis
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8443/healthz', timeout=4)"]
ENTRYPOINT ["aegis"]
CMD ["serve"]
