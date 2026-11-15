FROM rust:1-trixie
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang bind9-dnsutils netcat-openbsd jq util-linux procps curl dnsmasq-base iproute2 \
 && rm -rf /var/lib/apt/lists/*
RUN rustup component add llvm-tools \
 && curl -fsSL https://github.com/taiki-e/cargo-llvm-cov/releases/download/v0.9.1/cargo-llvm-cov-x86_64-unknown-linux-gnu.tar.gz -o /tmp/cargo-llvm-cov.tar.gz \
 && echo "b3f68e625481fed9b16444174f3fa5ebcdbde4a1878803a35eabe2dcefcdc41a  /tmp/cargo-llvm-cov.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/cargo-llvm-cov.tar.gz -C /usr/local/cargo/bin \
 && rm /tmp/cargo-llvm-cov.tar.gz
RUN curl -fsSL https://github.com/sourcefrog/cargo-mutants/releases/download/v27.1.0/cargo-mutants-x86_64-unknown-linux-gnu.tar.gz -o /tmp/cargo-mutants.tar.gz \
 && echo "dfe6dc37d0342c891d2829b5a695aa57c2d0edecef7e7d0399a30cc6e206411e  /tmp/cargo-mutants.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/cargo-mutants.tar.gz -C /usr/local/cargo/bin \
 && rm /tmp/cargo-mutants.tar.gz
RUN useradd --create-home --uid 1000 --user-group tester \
 && install -d -o tester -g tester /target /mutants /usr/local/cargo/registry \
 && chown -R tester:tester /usr/local/cargo
ENV CARGO_TARGET_DIR=/target
