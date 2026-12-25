# Test image for scripts/docker-test.sh: the workspace is bind-mounted read-only at /src and
# built into the /target volume, so the image only carries the toolchain and test tools.
FROM rust:1-trixie
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      clang bind9-dnsutils dnsmasq-base e2fsprogs iproute2 kmod netcat-openbsd openrc procps util-linux \
 && rm -rf /var/lib/apt/lists/*
# uid 1000 matches the usual host user, so the read-only /src bind mount stays readable and the
# daemon drops to the same uid as in a normal install.
RUN useradd --create-home --uid 1000 --user-group tester \
 && install -d -o tester -g tester /target /usr/local/cargo/registry \
 && chown -R tester:tester /usr/local/cargo
ENV CARGO_TARGET_DIR=/target
# OpenRC for the install stage. Debian's openrc has no localmount service (Debian's own init
# scripts mount filesystems), and nothing provides "net" in a container: stub the one and declare
# the other provided, so eyelidd.initd's `need net localmount` resolves as on Gentoo.
RUN echo 'rc_provide="loopback net"' >> /etc/rc.conf \
 && printf '#!/sbin/openrc-run\ndescription="test stub: filesystems are mounted by the container"\nstart() { :; }\n' > /etc/init.d/localmount \
 && chmod 0755 /etc/init.d/localmount
