# Test lanes

Contract for the global `test` skill. The skill reads this file to learn how
this repo selects and runs each test lane. For the test taxonomy and for where
to put a new test, see `docs/testing/testing-strategy.md`.

## Selection rules

- Selection is **marker-only**. Never give `pytest` a path. `testpaths` in
  `pyproject.toml` collects `test/` and `eval/`.
- The default `addopts` is
  `-m "not integration and not system and not llm and not eval"`. Thus a bare
  `pytest` runs the offline unit lane.
- A command-line `-m` overrides the default (the last `-m` wins). `-m` accepts
  boolean expressions. `-k` narrows **within** a lane by name substring.
- There is **no literal `unit` marker**. The unit lane is the untagged tests.
  Thus `-m "unit or llm"` does **not** add the unit tests. To run the unit tests
  **and** the `llm` lane, remove `llm` from the exclusion:
  `-m "not integration and not system and not eval"`.
- Use `--collect-only -q` to see which tests a selection gives before you run a
  live lane.
- Always use the project venv: `.venv/bin/pytest`.

```bash
.venv/bin/pytest                              # unit lane (the default addopts)
.venv/bin/pytest -m integration               # only the integration lane (offline)
.venv/bin/pytest -m system                    # only the system lane
.venv/bin/pytest -m "system or eval"          # union of two lanes
.venv/bin/pytest -m system -k uc1_onboard     # system lane, narrowed by name substring
```

## Lanes

| Lane | Selection | `test` skill profile | Needs |
|---|---|---|---|
| unit | bare `pytest` | `unit` | Nothing |
| integration | `-m integration` | `integration` | Nothing (offline: several AIAC units in one process, no cluster, no LLM endpoint). The tests are under `test/integration/`, a mirror of `src/aiac/`. |
| llm | `-m llm` | `system` | An LLM endpoint only (no cluster, no Keycloak) |
| system | `-m system` | `system` | A wired Kind cluster with the event path (NATS broker + Keycloak SPI), Keycloak admin credentials and an LLM endpoint. The tools `kubectl`, `kind` and `docker` or `podman` must be on `PATH`. Pytest must run on the host of the Kind node. See [`system` lane](#system-lane) for the image load and the skip conditions |
| eval | `-m eval` | `system` | Keycloak, an LLM endpoint, `opa` on `PATH` for the e2e level |

All live lanes (`llm`, `system`, `eval`) **skip cleanly** when their env is not
set. The `system` lane has more skip conditions (see [`system` lane](#system-lane)).
A skip is not a pass. A failure after the skip checks (for example the `system`
lane's image load) fails the tests.

## Env

The live lanes read the repo-root `.env` (gitignored): `LLM_BASE_URL`,
`LLM_API_KEY`, `LLM_MODEL`, `KEYCLOAK_URL`, `KEYCLOAK_ADMIN_USERNAME`,
`KEYCLOAK_ADMIN_PASSWORD`. Load it before you run a live lane:

```bash
set -a; . .env; set +a
```

A git worktree does not get the gitignored `.env` of the main checkout. Copy or
link it into the worktree first, or every live lane skips.

## `integration` lane

The integration tests make several AIAC units work together in one process, with
no cluster, no Keycloak and no LLM endpoint. So they need no env and no `.env`,
and they do not skip. The default `addopts` deselects them, so a bare `pytest`
does not run them. What they cover: `docs/testing/testing-strategy.md` →
Testing levels.

```bash
.venv/bin/pytest -m integration
```

## `llm` lane

The tests that call a real LLM but need no cluster (see
`docs/testing/testing-strategy.md` → The `llm` tag). The lane needs only
`LLM_BASE_URL` / `LLM_MODEL` / `LLM_API_KEY`.

The live tests of the split, the rules builder and the digester moved to sentry
with their code (s-and-p-team/sentry#14). They run in sentry's own `llm` lane,
from its checkout: `.venv/bin/pytest -m llm` after `uv sync --extra test --extra llm --extra rules-builder` (see sentry's README).

```bash
set -a; . .env; set +a
.venv/bin/pytest -m llm
```

## `system` lane

The system tests close the **real OPA evaluation loop**. They onboard through
the in-cluster Controller, send real HTTP requests **through AuthBridge**, and
assert the allow/deny of the **deployed OPA plugin**. They do not use
`opa eval`, so they do not need `opa` on `PATH`.

Preconditions:

- AIAC deployed on a rossoctl/Kind cluster that meets the platform
  preconditions in `k8s/aiac-deployment-guide.md` → Platform preconditions: OPA
  on the Kind platform (with the AIAC global combiner, which denies a pod that
  has no `AuthorizationPolicy` CR) and the Keycloak event-listener SPI.
- An LLM key that the endpoint accepts, in the Controller's Secret
  `aiac-system/aiac-agent-secret`. The in-cluster Controller does not read
  `.env`. If the endpoint refuses the key, each onboarding rolls back, and the
  fixtures fail with "its client is disabled: the onboarding failed and rolled
  back". The Controller log then shows `LLMCredentialsError`. To check or change
  the key: `k8s/aiac-deployment-guide.md`, step 3b, "Check or change the API key".
- An `aiac-agent` image with the not-ready naks (`AgentCardNotReadyError`,
  `WorkloadNotReadyError`). An older image can stall an onboarding for
  `ACK_WAIT` (600 s), longer than the onboarded gate.

Each gate of the stack helper names the step that is stuck: the operator did not
register the client, the workload is not on the operator's final template, the
workload is not onboarded, OPA does not enforce its CR, or a CR does not have
the expected roles and scopes. The message ends with a state dump (the operator,
bundle-service from the namespace, the Deployment, the AgentCard, the client
and its SPM, the CR content). The lane writes the CR captures and the
Controller logs to `test/system/artifacts/` (gitignored): a log before each
Controller roll and one at teardown. When the operator restarted or was replaced
during the run, a gate failure also saves the operator's log there.

Do **not** deploy the demo `github-agent` / `github-tool` yourself. The stack
helper (`onboarded_stack` or `pristine_stack` in `test/system/uc1_onboard.py`)
removes any demo workloads and their registrations. Then it loads the demo
images, deploys the workloads as the onboarding trigger, and removes them again
at teardown.

Fixture scope:

- Rungs 1-3 (`test_uc1_onboard_agent_only`, `test_uc1_onboard_agent_then_tool`,
  `test_uc1_onboard_tool_then_agent`) and `test_policy_pipeline` call
  `onboarded_stack` from a session-scoped fixture.
- `test_uc1_onboard_resync` and `test_uc1_onboard_failure_rollback` call it
  (or `pristine_stack`) from a module-scoped fixture.

Thus a session-scoped stack stays up until the session ends.

Image load: the helper runs `demo/assets/kind-load.sh` with no `--rebuild`.
The script builds an image only if it is not present. Otherwise it loads the
cached `localhost/github-*:latest` image. After a change to the `demo/assets`
source, run `demo/assets/kind-load.sh --rebuild` first, or the lane tests the
old image. The load targets the cluster named by `AIAC_KIND_CLUSTER`, else by a
`kind-<name>` kube-context, else `rossoctl`. If no Kind cluster has that name,
`kind-load.sh` prints `ERROR: Kind cluster '<name>' not found (kind get clusters)`.

Skip conditions, in this order, all before the image load:

1. The cluster is not wired (`require_pipeline`).
2. `KEYCLOAK_URL`, `KEYCLOAK_ADMIN_USERNAME` or `KEYCLOAK_ADMIN_PASSWORD` is not
   set (`require_env_or_skip`).
3. The Keycloak event path is not wired (`require_event_path`).

A failed image load fails the tests. It does not skip them.

Each callee, the tool included, checks its own inbound from its own CR.

The platform prerequisites, wiring and verification:
`k8s/opa-kind-runbook.md`. The fixture enables Direct Access Grants on the login
client `rossoctl` itself, once per session, and turns it off again at session end
if it turned it on, so the lane needs no manual realm step. A client attribute
records that the harness turned it on, so a run that is killed is undone by the
next run. A
manual probe with the password grant outside the lane needs the grant set by hand:
see the runbook section "Direct Access Grants on the login client". The per-loop
shape: `test/system/uc1_onboard.py`.

```bash
k8s/opa-kind-verify.sh && k8s/keycloak-spi-verify.sh   # the platform preconditions
set -a; . .env; set +a
.venv/bin/pytest -m system
```

## `eval` lane

The heavy, live-infra policy-pipeline evaluation suite under `eval/`. See
`docs/evaluation/`.

```bash
set -a; . .env; set +a
.venv/bin/pytest -m eval
```

## Smoke test (not a pytest lane)

This script calls every `Configuration` method against a live service at
`AIAC_PDP_CONFIG_URL` (default `http://127.0.0.1:7071`):

```bash
.venv/bin/python test/unit/idp/configuration/show_keycloak_data.py
```
