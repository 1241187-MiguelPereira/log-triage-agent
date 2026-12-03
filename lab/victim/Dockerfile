FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends openssh-server rsyslog && \
    rm -rf /var/lib/apt/lists/*

RUN mkdir -p /run/sshd /var/log/ssh && \
    useradd -m -s /bin/bash miguel && \
    echo "miguel:labpass123" | chpasswd && \
    echo "auth,authpriv.* /var/log/ssh/auth.log" > /etc/rsyslog.d/50-ssh.conf

COPY entrypoint.sh /entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
