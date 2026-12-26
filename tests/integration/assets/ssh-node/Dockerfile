FROM python:3.12-slim

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        iputils-ping \
        libcap2-bin \
        openssh-server \
        procps \
        sudo \
        tcpdump \
        tshark \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /run/sshd /etc/wirestride

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 22

ENTRYPOINT ["/entrypoint.sh"]
