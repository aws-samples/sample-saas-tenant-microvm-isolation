# Hardened runtime for untrusted tenant code on AWS Lambda MicroVMs.
#
# Base: the Lambda MicroVMs AL2023 minimal image. It ships the snapshot-safe
# OpenSSL build, which matters because every MicroVM restores from the same
# memory snapshot. Architecture: ARM64 (the MicroVM image default).
FROM public.ecr.aws/lambda/microvms:al2023-minimal

RUN microdnf -y install --setopt=install_weak_deps=0 python3.14 python3.14-pip shadow-utils \
    && microdnf clean all \
    && rm -rf /var/cache/dnf /var/cache/yum

# Unprivileged account for tenant code: no login shell, home is the scratch dir.
RUN groupadd --system tenant \
    && useradd --system --gid tenant --home-dir /tenant/work --no-create-home --shell /sbin/nologin tenant

# Libraries the platform provides to tenant code (like the Lambda runtime does).
# Tenant bundles vendor anything else; there is no internet egress at run time.
COPY requirements-tenant-libs.txt /tmp/requirements-tenant-libs.txt
RUN python3.14 -m pip install --no-cache-dir --disable-pip-version-check \
        --target /opt/tenant-libs -r /tmp/requirements-tenant-libs.txt \
    && rm /tmp/requirements-tenant-libs.txt \
    && chmod -R a-w /opt/tenant-libs

COPY agent/ /opt/runtime/agent/
COPY worker/ /opt/runtime/worker/
COPY validate_bundle/ /opt/runtime/validate_bundle/

RUN mkdir -p /tenant/code /tenant/work /run/tenant \
    && chown tenant:tenant /tenant/work \
    && chmod 0755 /tenant/code \
    && chmod 0700 /tenant/work \
    && chmod -R a-w /opt/runtime

WORKDIR /opt/runtime
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# The agent keeps root inside the guest only so it can start the worker as the
# `tenant` user. It exposes nothing beyond the hook (9000), app (8080), and
# loopback credential (9100) servers. The VM is the tenant boundary.
# Lifecycle hooks: port 9000. Application traffic: port 8080.
EXPOSE 8080
CMD ["python3.14", "-m", "agent.main"]
