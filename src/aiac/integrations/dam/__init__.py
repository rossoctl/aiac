"""Sentry on DAM: aiac's integration with DAM, as a service.

It watches DAM's Agent resources through the Kubernetes API. For every agent with Sentry on
(``spec.sentry: true``) it decides each tool of each of the agent's MCP Connections (each operation,
for a tool DAM decides per operation) from the agent's own description, with aiac's Policy Rules
Builder, and writes the decisions to DAM as that Connection's tool rules (``onboarding``). It also
splits the company security policy the operator writes in DAM into role rules, which go to DAM as
its company rules, and data rules, which go to dg, Sentry's data governance component (``company``,
``dg_rules``); and it fills dg's destination catalogue from the hosts of those Connections
(``destinations``). It keeps its
state in a ConfigMap (``state``).

- Run: ``python -m aiac.integrations.dam`` (in the aiac-agent image:
  ``python -m aiac.integrations.dam``, with ``PYTHONPATH=/app/src`` as the image sets it).
- Settings: ``settings.Settings``, every env name with its meaning and default.
- Health: ``GET /healthz`` and ``GET /readyz`` on ``AIAC_DAM_HEALTH_PORT`` (``health``).
- Logs: one JSON object per line on stdout, ``{"event": ..., ...}``.
- Dev tool: ``python -m aiac.integrations.dam decide --agent-json ... --connection-json ...``
  decides one agent on one Connection, with no cluster and no DAM.

Spec: ``docs/specs/components/dam-integration.md``.
"""
