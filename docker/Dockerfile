FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libc6-dev \
        libssl-dev \
        openssh-server \
        sudo \
        python3 \
        less \
    && rm -rf /var/lib/apt/lists/*

COPY docker/securemaild.c /opt/securemaild.c
RUN gcc -O2 -o /opt/securemaild /opt/securemaild.c -lssl -lcrypto \
    && strip /opt/securemaild \
    && rm /opt/securemaild.c

COPY docker/generate_flags.py /opt/generate_flags.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 7435 22

ENTRYPOINT ["/opt/entrypoint.sh"]
