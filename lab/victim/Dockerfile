FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends openssh-server rsyslog && \
    rm -rf /var/lib/apt/lists/*

RUN mkdir -p /run/sshd /var/log/ssh && \
    useradd -m -s /bin/bash miguel && \
    echo "miguel:labpass123" | chpasswd && \
    useradd -m -s /bin/bash targetuser && \
    echo "targetuser:targetpass123" | chpasswd && \
    for i in 01 02 03 04 05 06 07 08 09 10; do \
      useradd -m -s /bin/bash "user${i}" && \
      echo "user${i}:benignpass${i}" | chpasswd; \
    done && \
    echo "auth,authpriv.* /var/log/ssh/auth.log" > /etc/rsyslog.d/50-ssh.conf

COPY entrypoint.sh /entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
