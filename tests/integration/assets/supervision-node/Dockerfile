FROM python:3.12-slim

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        iputils-ping \
        openssh-server \
        procps \
        sudo \
        tcpdump \
    && rm -rf /var/lib/apt/lists/*

# paramiko is the only controller-side dependency the scenario needs that is not in the stdlib;
# wirestride itself is mounted from the repo at /opt/wirestride (PYTHONPATH) so the test runs the
# current source.
RUN pip install --no-cache-dir "paramiko>=5,<6"

RUN mkdir -p /run/sshd /opt/wirestride

COPY entrypoint.sh /entrypoint.sh
COPY scenario.py /scenario.py
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
