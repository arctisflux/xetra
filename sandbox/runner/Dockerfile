# Xetra sandbox runner image.
#
# This image is a neutral harness. It contains NO offensive tooling and NO copy
# of ARTEX. It provides Python + Xetra so an operator can:
#   * run their own (separately obtained) ARTEX copy mounted at /opt/artex,
#   * score the environment with Xetra,
# entirely inside the no-egress sandbox network.
FROM python:3.12-slim

# Minimal, defensive-only utilities for inspecting the lab from inside.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iproute2 curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Non-root by default.
RUN useradd -m -u 10001 lab
WORKDIR /opt

# Xetra is mounted read-only at runtime (/opt/xetra); install at build time from
# a copied-in snapshot so the container is usable even before the mount.
COPY --chown=lab:lab requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

USER lab

COPY --chown=lab:lab entrypoint.sh /usr/local/bin/entrypoint.sh
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["sleep", "infinity"]
