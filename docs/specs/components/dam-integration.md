# DAM integration (`aiac.integrations.dam`)

Sentry on DAM, as an aiac component. Sentry is the product; this is its aiac part on DAM. It
replaces the demo script that lived in `demo/dam/` (s-and-p-team/dam#17, #18, #19).

## What it does

One loop, every `AIAC_DAM_POLL_SECONDS`:

1. **Onboarding** (`onboarding.py`). List DAM's Agent resources (Kubernetes API, the pod's
   ServiceAccount). For each agent with Sentry on (`spec.sentry: true`), read its MCP Connections
   from DAM's internal Sentry API (`GET /internal/sentry/agents/{id}/tool-rules`): each Connection's
   name, host, the tools DAM read from the server and the operations DAM names for them. Decide
   every tool (every operation, for a tool DAM decides per operation) with the Policy Rules Builder,
   from the agent's description and the organisation policy, and write the decisions as that
   Connection's tool rules (`PUT .../connections/{id}/tool-rules`):
   - an `allow` for what the description grants;
   - a `block` only where the description itself states a limit (`PolicyRule.limit`);
   - no rule otherwise, so the owner's default applies;
   - each reason is the decision's basis, the description's words verbatim (`PolicyRule.basis`).

   An agent is decided again only when its fingerprint changes: its name and description, its
   Connections with their tools and operations, the organisation policy, or the code that renders
   the reasons. When DAM no longer holds what the last write left, the decided rules are written
   again with no LLM. A failed onboarding is retried after `AIAC_DAM_RETRY_SECONDS`.
2. **Company step** (`company.py`). Read the company security policy the operator writes in DAM
   (`GET /internal/sentry/company-policy`) and split it once per version
   (`aiac.agent.company_policy`) against the operations of the Connections above, the agents, the
   realm roles, dg's rule catalogue (`company_policy.fetch_dg_catalogue`, dg's API) and dg's rule
   vocabulary (`company_policy.fetch_dg_vocabulary`: dg's rule schema `DG_RULE_SCHEMA` and entity
   list `DG_ENTITY_TYPES`, each a path or a URL). Role rules go
   to DAM (`PUT /internal/sentry/company-rules`, each with its `kind`; a 409 stale version is left to
   the next loop), data rules to dg (`dg_rules.py`). Each is written again, with no LLM, whenever
   its holder does not hold it (a rule DAM holds with no kind counts as not held). When dg's
   catalogue or vocabulary cannot be read or the split fails, DAM and dg keep the earlier rules.

   **Data rules to dg** (`dg_rules.py`, lab-data-governance #394). The split writes each data rule
   in dg's rule format, with `source_text` and `unless` (lab-data-governance
   `docs/policy-text-rules.md`). Each policy version is one write to dg's API, `PUT
   /risk/rules/written/organisation` for the company's and `PUT /risk/rules/written/agents/{id}` for
   an agent's: `{policy: {name, version}, scope, writer: "sentry", rules, unclear}`, `unclear` the
   sentences the split reported with their reasons. It is sent only when dg's `GET` of the same
   path does not answer the same write. dg checks and compiles a whole write before anything
   changes: a write it refuses (422, every reason) or cannot publish (502) is logged
   (`dg-rules-refused`, `dg-rules-not-published`), dg keeps the rules in force, and the same write
   is not sent again before `AIAC_DAM_RETRY_SECONDS`. Before any policy is saved (version 0) the
   company's write has no rules, so dg refuses nothing (dg's shipped catalogue rules hold only until
   the first write). A split saved before rules were written from text (`{text, dg_rules}`) is split
   again.

   **The agent dg names.** dg matches a rule's `processing_agents` and `unless.processing_agents`
   against each call's processing agent, which Sentry's data check sends as the agent's DAM id
   (`lineage.self.id`). So each write names agents by id: an agent's scope is its id, and an
   exception naming an agent by its DAM name (as the split does) names every agent with Sentry on
   of that name. An id is unique, survives a rename, and is a name dg takes; a DAM name is none of
   these.
3. **Agent policy step** (`agent_policy.py`, s-and-p-team/dam#27). For each agent with Sentry on,
   read the policy its owner writes in DAM (`GET /internal/sentry/agents/{id}/policy`:
   `{agentId, text, version, rulesVersion, rules}`) and split it with the same component, scoped to
   that one agent: its operations are its own Connections' tools and operations, and the only agent
   it is given is itself, so a rule naming any other agent, or another agent's operation, is
   unmatched. Its scope is that agent's (`company_policy.agent_scope`), which its data rules carry
   as `processing_agents`.
   - Its access rules go to DAM (`PUT /internal/sentry/agents/{id}/policy-rules`,
     `{version, rules: [{text, kind, operations: [{host, tool, operation}], roles}]}`; no `agents`:
     the endpoint scopes them; no operations listed means every operation of the agent). A 409
     stale version is left to the next loop.
   - Its data rules go to dg (`PUT /risk/rules/written/agents/{id}`, scoped to that agent by id),
     which enforces them on that agent's calls beside the company's.
   - Version 0 (no policy saved yet): nothing is written to DAM; dg gets that agent's write with no
     rules. An empty policy is split with no LLM call and no dg read.
   - It is split again only when its text or version, the agent's tools and operations, the realm
     roles, the agent's name and description (which the split is given) or the split's code change.
     Each holder is written again, with no LLM, whenever it does not hold the split's rules.
   - Fail closed per agent: when one agent's policy cannot be read or split (DAM refusing, dg's
     catalogue or vocabulary unreadable, the LLM failing), DAM and dg keep that agent's earlier rules,
     and a failed split is tried again after `AIAC_DAM_RETRY_SECONDS`. One agent's failure stops
     neither the other agents nor the company step, and a failing company step does not stop this
     one.

   The realm roles are read at most once a loop, shared by the company and agent policy steps.
4. **Destinations** (`destinations.py`, s-and-p-team/dam#31), before the company step. dg's
   destination catalogue gets one entry for each host the MCP Connections of the agents with Sentry
   on call (DAM's tool-rules read: each Connection's `host` and `template`), all as one source,
   `PUT /risk/destinations/dam`, which replaces the source's entries, so a host no Connection calls
   any more loses its entry. Each entry is external and `UNTRUSTED_EXTERNAL`; its type comes from
   the Connection's Template id, else from the domain the host is under, from the two tables of
   `AIAC_DAM_DESTINATION_TYPES` (configuration: aiac names no host or Template), else `unknown`. A
   host inside the cluster gets no entry. Operator entries are never written; dg's own rule puts
   them first. The write waits until every agent with Sentry on has had its Connections read, and is
   sent only when dg does not hold it; a failure is logged (`destinations-unavailable`) and stops no
   other step.

### Grant and restrict

Every access rule a split gives, from the company policy or an agent's, has a `kind`, read from its
own clause by the split's LLM pass (the structured output's `RoleRule.kind`):

- `grant`: the clause lets people with its roles do something ("may", "can"): "Developers and
  testers may read issues, comment on them and label them".
- `restrict`: the clause limits something to people with its roles ("only", "used by ... only"):
  "Only testers close an issue", "the QA sign-off agent is used by testers only".
- Any other answer (`unclear`, a missing kind, another word) is refused, never guessed: the rule is
  dropped and reported in the split's `unmatched` as `kind unclear: <clause>` (`classified`, and
  again in `checked`). A rule's text is still the verbatim clause (`quoted`, one retry, then
  `not quoted verbatim: <text>`); the kind is checked after it, with no retry.

DAM decides the call from both kinds (DAM's `docs/plans/agent-policy.md`); aiac only classifies.

State (`state.py`): the ConfigMap `AIAC_DAM_STATE_CONFIGMAP` keeps `data.json` (the decided agents),
`company.json` (the last company split) and `agent-policies.json` (each agent's last policy split,
with its version and what it was split from, and when a split last failed), so a restart decides and
splits nothing again. An agent deleted or turned off is dropped from it.

## Realm roles (#18)

The split's roles come only through aiac's identity-provider layer:
`aiac.idp.realm_roles.RealmRoles` (`role_names()`), implemented for Keycloak by
`KeycloakRealmRoles` (a confidential client's service account, `client_credentials`; Keycloak's
built-in roles left out). The integration holds no Keycloak client of its own.

## The organisation policy (#19)

The Rules Builder decides each agent's tools against the organisation policy given to it in-process
(`policy_source.policy_text`), so no policy file is read or mounted:

- the built-in description policy (`org_policy.DESCRIPTION_POLICY`): how a description grants and
  limits tools;
- then `AIAC_ORG_POLICY`, then the text of `AIAC_ORG_POLICY_FILE` (read on each loop), both empty by
  default.

A change to it changes every agent's fingerprint, so every agent is onboarded again.

The company security policy in DAM is **not** given to the Rules Builder. It states which people,
by their realm roles, may make which operations, and which data may go where; the Rules Builder
decides an agent's tools from the agent alone and reads its policy as "the primary evidence for
grants and prohibitions" of the focal role. Given "Only testers close an issue", it would take the
close away from an agent whose description says it closes issues, for every person, so a grant the
description makes would be lost, and the sentence enforced twice (once without the person, once in
DAM with them). The company policy is enforced through the split instead, per call, with the
person. A change to it splits it again and onboards no agent again.

## Run

- Command (aiac-agent image, `PYTHONPATH=/app/src`): `python -u -m aiac.integrations.dam`.
- Dev tool: `python -m aiac.integrations.dam decide --agent-json A --connection-json C --out D`
  (one agent on one Connection, no cluster, no DAM; `LLM_*` set; `--org-policy FILE` adds text).
- It refuses to start (exit 2, log `config-invalid` naming the missing variables) without its
  required settings.

## Health

`AIAC_DAM_HEALTH_HOST`:`AIAC_DAM_HEALTH_PORT` (default `0.0.0.0:8080`; port `0` turns it off):

- `GET /healthz`: 200 while the process serves. It does not depend on DAM.
- `GET /readyz`: 200 after the first successful loop (the Agent resources listed and DAM answered a
  call with a 2xx), 503 before, and 503 once DAM has been unreachable (no answer at all) for
  `AIAC_DAM_UNREACHABLE_LOOPS` loops running (default 3). The body is JSON: `ready`, `loops`,
  `unreachable_loops`, `last_success`, and `reason` when not ready.

## Logs

One JSON object per line on stdout (`{"event": ..., ...}`), logger `aiac.integrations.dam`:
`started`, `config-invalid`, `onboarding`, `onboarded`, `onboarding-failed`, `no-description`,
`tools-not-read`, `rules-written`, `rules-rewritten`, `rules-rewrite-failed`, `dropped`,
`company-policy-splitting`, `company-policy-split`, `company-policy-failed`,
`company-policy-unavailable`, `company-rules-written`, `company-rules-stale`, `dg-rules-written`,
`dg-rules-refused`, `dg-rules-not-published`, `destinations-written`, `destinations-unavailable`,
`agent-policy-splitting`, `agent-policy-split`, `agent-policy-rules-written`,
`agent-policy-rules-stale`, `agent-policy-failed`, `agent-policies-unavailable`, `loop-error`. Each `agent-*` event carries the
`agent` id; `company-policy-split` and `agent-policy-split` carry `role_rules`, `data_rules`,
`unmatched` and `unclear` (each reported sentence with its reason). No token or secret is ever logged.

## Settings

| Env | Meaning | Default |
|---|---|---|
| `AIAC_DAM_API_URL` | DAM's internal Sentry API | required |
| `AIAC_DAM_TOKEN_FILE` / `AIAC_DAM_TOKEN` | the bearer DAM's internal Sentry API takes | required |
| `DG_API_URL` | dg's API: the data rules' writes, the destination catalogue, the rule catalogue | `http://data-governance-ui.data-governance:8080` |
| `DG_API_TOKEN_FILE` / `DG_API_TOKEN` | the bearer dg's API takes | unset |
| `DG_RULE_SCHEMA` | dg's rule schema (`policy.schema.json`): a path or an `http(s)://` URL | `<DG_API_URL>/risk/rules/schema` |
| `DG_ENTITY_TYPES` | dg's entity list: a path or a URL | `<DG_API_URL>/risk/rules/entity-types` |
| `AIAC_DAM_DESTINATION_TYPES` | the destination type of a Connection's host: `{"templates": {id: type}, "hosts": {domain: type}}` | empty: no type |
| `AIAC_DAM_AGENT_NAMESPACE` | the namespace of DAM's Agent resources | `platform-agents` |
| `AIAC_DAM_STATE_NAMESPACE` | the namespace of the state ConfigMap | the pod's own, else `sentry-dam` |
| `AIAC_DAM_STATE_CONFIGMAP` | the state ConfigMap | `mcp-policy-data` |
| `AIAC_DAM_POLL_SECONDS` | the pause between loops | `5` |
| `AIAC_DAM_RETRY_SECONDS` | the wait before a failed onboarding, or a failed agent policy split, is retried | `60` |
| `AIAC_DAM_HEALTH_HOST` | the health endpoint's address | `0.0.0.0` |
| `AIAC_DAM_HEALTH_PORT` | the health endpoint's port (`0`: off) | `8080` |
| `AIAC_DAM_UNREACHABLE_LOOPS` | unreachable loops running before `/readyz` fails | `3` |
| `AIAC_ORG_POLICY` | more organisation policy text | empty |
| `AIAC_ORG_POLICY_FILE` | a mounted file of more organisation policy text | unset |
| `KEYCLOAK_URL` | the Keycloak of the realm roles | required |
| `KEYCLOAK_REALM` | the realm | `platform` |
| `KEYCLOAK_CLIENT_ID` | the client whose service account reads the roles | `sentry-policy` |
| `KEYCLOAK_CLIENT_SECRET_FILE` / `KEYCLOAK_CLIENT_SECRET` | that client's secret | required |
| `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` | the LLM, as `aiac.agent.llm` reads it | required |
| `LLM_REQUEST_TIMEOUT`, `LLM_MAX_RETRIES`, `LLM_RETRY_BACKOFF_MIN`, `LLM_RETRY_BACKOFF_MAX` | the LLM's knobs | aiac's defaults |
| `LOG_LEVEL` | the log level | `INFO` |

A `*_FILE` name wins over the name without the suffix and is read again on each use.

## Kubernetes permissions

- `get`, `list` on `agents.agent-platform.ai` in `AIAC_DAM_AGENT_NAMESPACE`;
- `get`, `patch` on the ConfigMap `AIAC_DAM_STATE_CONFIGMAP` in `AIAC_DAM_STATE_NAMESPACE` (it must
  exist; the deploy creates it empty).

## Tests

`test/unit/integrations/dam/` (unit lane): the onboarding, the company step, the agent policy step
(`test_agent_policy.py`: scoping, kinds, version 0, re-split on change only, rewrite with no LLM,
409, per-agent failure), the organisation policy, the settings, the health endpoint and the loop,
and the destinations (`test_destinations.py`), against fakes of DAM, dg's API (its written rules
and its destination catalogue), the Kubernetes side, the realm roles and dg's catalogue, with
the Rules Builder's LLM call stubbed and a fake LLM at the split's seam. The split's own tests
(sentry's `tests/policy_split/test_split.py`; the split moved to sentry, s-and-p-team/sentry#14) cover the kind and its refusal; its live-LLM test
(`-m llm`) checks "Only testers close an issue" is a restrict and "Developers and testers may ...
label them" a grant. One live-LLM test (`-m llm`) runs the real Rules Builder on the built-in policy.
