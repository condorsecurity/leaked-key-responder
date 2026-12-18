# Leaked Key Responder sandbox image.
# Minimal on purpose: one static binary per capability, so OpenShell can grant network per
# *binary* and per *HTTP route* instead of to an interpreter that can run anything.
FROM nvcr.io/nvidia/base/ubuntu:24.04
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 ca-certificates curl jq git openssh-client \
 && rm -rf /var/lib/apt/lists/*
COPY tools/ /opt/ir/bin/
RUN chmod 0755 /opt/ir/bin/* && ln -s /opt/ir/bin/* /usr/local/bin/
WORKDIR /sandbox
