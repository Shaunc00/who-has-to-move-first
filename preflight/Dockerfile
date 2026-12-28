# strongSwan 6.1.0, unmodified upstream release, used at both ends of the lab.
# It is built without the userspace IPsec engine, so only the Linux kernel can carry the tunnel.
FROM debian@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
ARG URL=https://github.com/strongswan/strongswan/releases/download/6.1.0/strongswan-6.1.0.tar.bz2
ARG SHA256=fe6c97481298767213cfc2e9a1da29fdd8018d481ff4cb9cf0283099654f20d4
RUN apt-get update && apt-get install -y --no-install-recommends \
      bzip2 ca-certificates curl gcc iproute2 iputils-ping libc6-dev libssl-dev make openssl pkg-config procps tcpdump \
 && curl -fsSL -o /tmp/ss.tar.bz2 "$URL" \
 && echo "$SHA256  /tmp/ss.tar.bz2" | sha256sum -c - \
 && mkdir /tmp/ss && tar xjf /tmp/ss.tar.bz2 -C /tmp/ss --strip-components=1 && cd /tmp/ss \
 && ./configure --prefix=/opt/ss --sysconfdir=/etc --disable-defaults --enable-charon --enable-ikev2 --enable-swanctl \
      --enable-vici --enable-openssl --enable-pem --enable-pkcs1 --enable-pkcs8 --enable-x509 --enable-constraints \
      --enable-pubkey --enable-nonce --enable-random --enable-drbg --enable-kdf --enable-hmac --enable-sha2 \
      --enable-aes --enable-gcm --enable-kernel-netlink --enable-socket-default --enable-updown \
 && make -j"$(nproc)" && make install && rm -rf /tmp/ss /tmp/ss.tar.bz2 /var/lib/apt/lists/*
COPY node.sh /usr/local/bin/node.sh
CMD ["sleep", "infinity"]
