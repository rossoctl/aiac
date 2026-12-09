# Build context: aiac/src/, and the named context `sentry` (below).
FROM python:3.13-slim@sha256:9d2e5553305c7c7b0097999bb17187c69b921ccd6bc9d40e4bb5ebe652c00285

WORKDIR /app

# Create the non-root user up front so copied files can be owned by it.
RUN useradd --no-create-home --uid 10001 aiac

# sentry, the platform-free core aiac depends on (s-and-p-team/sentry#14), comes from the named
# build context `sentry`, a checkout of s-and-p-team/sentry:
#   docker build --build-context sentry=../sentry-core -f <this Dockerfile> ... src/
# (podman build takes the same flag). requirements.txt installs it from /sentry; the copy is removed
# after the install. Once s-and-p-team/sentry is pushed, requirements.txt names it as a git
# dependency instead, and this copy and the flag go.
COPY --from=sentry pyproject.toml README.md .gitignore /sentry/
COPY --from=sentry src /sentry/src
COPY --chown=10001:10001 aiac/policy/model_store/service/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && rm -rf /sentry

COPY --chown=10001:10001 . /app/src
ENV PYTHONPATH=/app/src

# Drop privileges.

# Directory for the SQLite backend. Must match the dir of SERVICEPOLICY_DB_PATH's
# default (/data/policy_model.db in aiac.policy.model_store.service.main); in production this
# is typically a mounted PV, but create it so a default-path start does not fail.
# Owned by the non-root user so a default-path start can write the SQLite file.
RUN mkdir -p /data && chown 10001:10001 /data

USER 10001

CMD ["uvicorn", "aiac.policy.model_store.service.main:app", "--host", "0.0.0.0", "--port", "7074"]
