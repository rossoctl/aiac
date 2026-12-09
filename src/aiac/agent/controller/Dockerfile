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
COPY --chown=10001:10001 aiac/agent/controller/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && rm -rf /sentry

COPY --chown=10001:10001 . /app/src
ENV PYTHONPATH=/app/src

# Drop privileges.
USER 10001

EXPOSE 7070

# The same image runs the DAM integration (aiac.integrations.dam) with:
#   command: ["python", "-u", "-m", "aiac.integrations.dam"]   (health on port 8080: /healthz, /readyz)
CMD ["uvicorn", "aiac.agent.controller.routes:app", "--host", "0.0.0.0", "--port", "7070"]
