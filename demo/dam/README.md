# Sentry on DAM

The DAM integration is no longer a demo script. It is an aiac component:
[`src/aiac/integrations/dam/`](../../src/aiac/integrations/dam/), specified in
[`docs/specs/components/dam-integration.md`](../../docs/specs/components/dam-integration.md).

- Run it from the aiac-agent image: `python -m aiac.integrations.dam`.
- Its settings, with their defaults: `aiac.integrations.dam.settings`, or the spec.
  [`example.env`](example.env) lists them for a local run.
- Health: `GET /healthz` and `GET /readyz` on `AIAC_DAM_HEALTH_PORT` (8080).
- Tests: `test/unit/integrations/dam/` (the unit lane, a bare `.venv/bin/pytest`).
- Decide one agent on one Connection, with no cluster and no DAM (needs `LLM_*`):
  `python -m aiac.integrations.dam decide --agent-json agent.json --connection-json connection.json --out decisions.json`.

The organisation policy the Rules Builder decides against is built into the component
(`aiac.integrations.dam.org_policy`); an install can add text with `AIAC_ORG_POLICY` or
`AIAC_ORG_POLICY_FILE`. Nothing in this directory is needed to run it.
