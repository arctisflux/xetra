# Deliberately-vulnerable lab target.
#
# This container is a validation fixture for the Xetra sandbox. It runs a
# trivial HTTP listener so an "exposed service" exists inside the lab, and it
# publishes its own intentional-weakness profile at /opt/profile.yaml so the
# validation step can turn it into a Xetra inventory.
#
# It ships NO exploit code. The "vulnerabilities" are declared configuration
# (default creds, weak TLS settings, etc.), present only to prove Xetra detects
# them. It only ever runs on the no-egress labnet.
FROM python:3.12-slim

RUN useradd -m -u 10002 target
WORKDIR /opt
COPY profile.yaml /opt/profile.yaml
COPY serve.py /opt/serve.py

USER target
# Trivial listener so the lab has an "open port" to observe. Binds lab-only.
EXPOSE 8080
CMD ["python", "/opt/serve.py"]
