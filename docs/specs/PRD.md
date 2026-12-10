# PRD: AI-based Access Control (AIAC)

## Abstract

AI-based Access Control (AIAC) is a Rossoctl platform extension that automates RBAC/ABAC policy
enforcement for AI agents running on Kubernetes. A LangGraph-based AI agent continuously translates
a natural-language access control policy — stored in a vector knowledge base — into concrete
permission configurations in the active Policy Decision Point (PDP), eliminating manual policy
administration and preventing policy drift as services and roles evolve. The PDP backend is OPA,
which evaluates the Rego rules that AIAC renders from LLM-selected policy rules; Keycloak remains the identity provider for entity
management (subjects, roles, services).

AIAC writes one `AuthorizationPolicy` CR for each managed service, agent or tool. Each callee's
own inbound OPA decides each call to it, from the callee's own CR. The outbound of every service is
a pass-through (D24, D34).

---

## 1. Problem Description

Rossoctl AI agents call services across a shared platform. Every call must carry a token scoped to
exactly the permissions the caller's role entitles on the target service. Without a dedicated
policy management layer, access policy ends up scattered across per-deployment configuration,
creating three compounding problems:

1. **Policy drift** — new services and roles are onboarded without corresponding permission
   updates because there is no automated mechanism to apply them.
2. **Distributed policy intent** — no single authoritative source declares what roles may do;
   policy knowledge is fragmented across deployments.
3. **Manual administration overhead** — keeping OPA policy rules consistent with a growing fleet
   of agents and tools requires ongoing human attention with no audit trail.

---

## 2. Problem Solution

AIAC introduces a strict three-layer model that cleanly separates policy concerns: a **Policy
Management** layer (AIAC Agent) that translates natural-language policy into PDP configuration, a
**Policy Decision** layer (OPA) that evaluates caller entitlements, and a **Policy Enforcement**
layer (AuthBridge) that intercepts traffic and exchanges tokens but carries no policy knowledge of
its own.

The AIAC Agent subscribes to an event stream (NATS JetStream) and reacts to entity lifecycle
events — new services, role changes, policy updates — by retrieving the current policy from a RAG
knowledge base, reading the current policy state from the Policy Model Store, and applying the
minimal required diff via a dedicated PDP Policy Writer. **Policy intent lives entirely in the PDP,
not in per-pod configuration.**

Each callee (agent or tool) checks the access to itself in the inbound OPA of its own AuthBridge
sidecar, from its own CR. The outbound of every service is a pass-through (D24, D34).

**Status: not built yet** — the RAG knowledge base. The Agent reads the policy from the file
`AIAC_POLICY_FILE` (default `/etc/aiac/policy.md`).

---

## 3. Design Principles

### PDP/PEP separation

AIAC enforces a strict three-layer model:

| Layer | Component | Role |
|---|---|---|
| **Policy Management** | AIAC Agent | Translates natural-language policy into PDP configuration on every trigger |
| **Policy Decision (PDP)** | OPA | Evaluates the Rego rules that AIAC renders; decides what a caller may access |
| **Policy Enforcement (PEP)** | AuthBridge | Intercepts traffic; exchanges tokens; carries no policy knowledge |

The PEP (AuthBridge) is a pure enforcement layer. Its outbound plugin, `token-exchange-aiac`, has no routes: it derives the target `audience` from the destination host (`spiffe://<trust-domain>/ns/<namespace>/sa/<service>`) and performs an RFC 8693 token exchange for it, with no `scope` parameter. A destination that Keycloak has no client for passes through un-exchanged; a client that exists but is not granted to the caller is refused (403) before OPA. OPA evaluates the caller's role against the Rego rules and returns an allow/deny decision for the request (default deny; for each invoked MCP tool, in the tool's own inbound); the IdP (Keycloak, via AuthBridge) issues the exchanged token for the target `audience`.

AIAC needs no routes and no requested scopes. Because `token-exchange-aiac` sends no `scope`, a target is granted to a caller only by a **default** client scope of the caller's client (an optional scope is never applied): the operator's audience scope `agent-<ns>-<workload>-aud`, which the UC-1 system harness and the runbook attach as a default scope of the agent. A scope that a target reads, such as `github-full-access` for the production `github-tool` to select a GitHub PAT, reaches a token only as a default scope of the caller too, and then every token the caller gets lists it, whoever the user is. So the demo does not grant `github-full-access`: the production tool uses its public PAT, and a per-user grant is an open design question of that tool's demo (rossoctl/cortex#1540). These scopes are outside the AIAC policy: the Rego that AIAC renders reads only `input.identity.subject` and `input.identity.client_id` of the identity, and `input.mcp.method` and `input.mcp.params.name` of the MCP request. It never reads the scopes of the token (`input.identity.scopes`). The plugin configuration carries only the routing convention (the audience template). The AIAC policy intent lives entirely in OPA, kept current by AIAC.

### Where OPA checks the access

OPA checks the access to a **callee** (a service that is called, agent or tool) in the inbound OPA
of the callee, from the callee's own CR (D34). Every managed service has a CR (D20).

| Callee | Who checks a call to it | Inbound request package of its CR | Outbound request package of its CR |
|---|---|---|---|
| **agent** | the agent's own inbound OPA | agent-level check (D26a) | pass-through (D24) |
| **tool** | the tool's own inbound OPA | per-tool check (D26) | pass-through (D24) |

Detail: [components/pdp-policy-writer-opa.md](components/pdp-policy-writer-opa.md).

---

## 4. Major Use-Cases

Note: the code numbers the use cases differently — UC3 is Role Update (`uc/role_update/`) and UC4 is Service Offboarding (`uc/offboarding/`).

### UC-1 · Continuous Access Reconciliation (On-boarding / Off-boarding)

**Trigger:** A Role or Keycloak Client is created, updated, or removed.

The Keycloak SPI listener publishes a scoped event to the Event Broker. The AIAC Agent retrieves
relevant context from the RAG store, reads the current policy state from the Policy Model Store,
and asks the LLM to compute the minimal permission diff scoped to the affected entity. The diff is
validated by a second LLM pass and applied to OPA as updated Rego rules. Supports both
**auto-apply** (fully automated, least-privilege) and **recommendation + human review** modes.

**Status: not built yet** — the recommendation + human review mode, and the event trigger for a
removal. Offboard is HTTP-only (`POST /apply/offboard/{service_id}`). Role removal is not handled.
Role Update is a stub. The policy comes from `AIAC_POLICY_FILE`, not from the RAG store.

### UC-2 · Policy Update Reconciliation

**Trigger:** An operator ingests updated documents into the RAG store.

After ingestion the RAG Ingest Service publishes a build event. The AIAC Agent retrieves all
relevant context, computes a full policy diff against the current policy state in the Policy Model
Store, and applies the delta.
A `rebuild` variant (operator-only, direct HTTP) recomputes from scratch — used when policy
changes are too broad for incremental diff. It ends with one `PUT /policy`, which replaces every
AIAC CR (D28a). It does not clear the OPA policy first, because a pod that has no CR is denied (D20).

**Status: not built yet** — the Build and Rebuild sub-agents are stubs that return no rules.
Rebuild clears nothing. The RAG Ingest Service is not built.

### UC-3 · Entitlements Review

**Trigger:** Operator request (on-demand or scheduled).

The agent evaluates all current OPA policy rules — including manually added ones that AIAC did not
create — against the natural-language policy. It reports compliant, non-compliant, and
policy-agnostic entitlements, enabling audit and remediation workflows.

**Status: not built yet** — no code for the entitlements review.

### UC-4 · Access Request

**Trigger:** User request via chatbot.

A user requests an entitlement grant. The agent verifies the request against the policy
(permissive approach) and either auto-grants or routes to a human approver (man-in-the-loop).
Manually granted entitlements are flagged as policy-agnostic and surfaced during UC-3 reviews.

**Status: not built yet** — no code for the access request.

---

## 5. Architecture Overview

Nine components across five Kubernetes Pods plus a Python library layer, all implemented in Python (≥ 3.12; the images run 3.13). External dependencies: Keycloak Admin API, an LLM API, and an embedding API. The Keycloak SPI listener (Java) lives in `keycloak-spi/` in this repo (see `keycloak-spi/README.md`).

### Component Summary

| # | Component | Description |
|---|-----------|-------------|
| 1 | **IdP Configuration Service** | REST service that exposes IdP entity data (subjects, roles, services, scopes) for read and write operations. Read methods enrich services with assigned roles/scopes and enrich roles with child roles. Backed by Keycloak. Python library: `aiac.idp.configuration`. |
| 2 | **PDP Policy Writer** | REST service that renders Rego from a policy model and writes it to the OPA backend. Writes the two Rego request packages to one `AuthorizationPolicy` Kubernetes CR per managed service, agent or tool (D20). Routes (D18c): `POST /policy` (upsert), `PUT /policy` (replace), `DELETE /policy/services/{service_id:path}`, `DELETE /policy`, `GET /health`. Exposed as ClusterIP service `aiac-pdp-policy-service:7072`. Python library: `aiac.pdp.policy.library`. |
| 3 | **Policy Model Store** | REST service that owns an in-memory cache of `ServicePolicyModel` (SPM) rows, keyed by `service_id`, backed by SQLite as the authoritative structured policy store. Enables the Policy Computation Engine to read current SPM state for additive merging. `GET /policy/services` with no `role` returns every SPM (library: `list_service_policies()`), for the resync ([C3](components/policy-model-store.md#policy-model-store-service)). Deployed as a dedicated single-replica StatefulSet (`aiac-policy-model-store`) at `:7074`. Python library: `aiac.policy.model_store.library`. |
| 4 | **Policy Computation Engine** | Pure Python library module (`aiac.policy.computation`). No service, no Kubernetes deployment. Receives `list[PolicyRule]` from the AIAC Agent Controller (UC1: the Orchestrator's `onboard_and_apply`). Routes each rule to the SPM of the service that owns its scope (`scope.serviceId`). The IdP reads are `get_services()` and `get_roles()`: the PCE renders the current role holders, not the `actorIds` copy in a stored edge (D32). Additively merges the rules into the `ServicePolicyModel`s in the Policy Model Store. Then the policy-model stage (D23) builds the policy model for the affected services and pushes it to the PDP Policy Writer: the SPMs that the run touched. The **managed set** is the services that have a stored SPM (D21). Entry points: `compute_and_apply(rules, override, focus_service)`, `decommission(service_id)`, `quarantine(service_id, deleted_roles)`, `resync()` (D28), `bootstrap(service_id, service_type)` (the CR of a tool before its Provision), `drop_bootstrap(service_id)` (deletes the bootstrap CR of a service that has no stored SPM, after a failed onboarding that runs no quarantine), `rerender_role(role_id)` (a role-mapping event: a new render with no PRB run, D32), `policy_model_for(service_id)` (read-only, D18). |
| 5 | **Policy and Domain Knowledge RAG** | ChromaDB vector store holding the access control policy and domain knowledge in persistent, queryable form, populated via a co-located RAG Ingest Service. **Status: not built yet** — no ChromaDB or RAG Ingest Service code or manifest. |
| 6 | **Policy Guardrails Agent** | Verification gate co-located with ChromaDB and the RAG Ingest Service in the RAG Pod. Every document is checked before the RAG Ingest Service writes it to ChromaDB. Reachable only on the RAG Pod's loopback network — not exposed on the RAG Pod's ClusterIP Service. One service, two API families (`policy`, `domain-knowledge`); the `policy` family runs LLM-backed hygiene + corpus-contradiction checks (defined), `domain-knowledge` specced later. **Status: not built yet** — no code or manifest. |
| 7 | **Event Broker** | NATS JetStream pod that decouples event producers (Keycloak SPI listener, RAG Ingest Service) from the AIAC Agent. Provides durable, at-least-once delivery from the stream on, with automatic replay on Agent pod restart. The Keycloak SPI publish into the stream is core NATS, at most once (D33). The competing consumer gives each message to one consumer at a time. A redelivery (after `AckWait`, or after the delay of a nak) can run a handler again for the same event, so the handlers are replay-safe (see [components/event-broker.md](components/event-broker.md#delivery-guarantees) and [components/aiac-agent/uc1-service-onboarding.md](components/aiac-agent/uc1-service-onboarding.md)). |
| 8 | **AIAC Agent** | LangGraph-based AI agent triggered by Event Broker subscriptions (`aiac.apply.>` subjects) and directly by the operator over HTTP: `rebuild` and `offboard` (HTTP only), `POST /apply/role-members/{role_id}` (the repair of a lost role-mapping event, D32) and `POST /apply/service/{uuid}` (a manual onboarding after a lost or dead-lettered event, D33, or a D31 re-link). Retrieves the current policy from the RAG store (not built yet: the policy comes from `AIAC_POLICY_FILE`), interprets it against the current policy state in the Policy Model Store, and applies the required policy changes immediately. A genuine grant/prohibit conflict aborts the apply and is returned as a `422` `ConflictReport`. An onboarding runs the precondition checks first; a failed check gives `409` (D30). At each start, the Controller runs the start check and the resync before it serves (D28, D30). A role-mapping event (`aiac.apply.role-members.{role-id}`, or the route `POST /apply/role-members/{role_id}`) makes the Controller call the PCE `rerender_role`: the CRs that use the role get the current holders, with no PRB run (D32). |
| 9 | **Python library** | Python API library provides typed access to IdP and policy services via `aiac.idp.configuration`, `aiac.policy.model`, `aiac.policy.model_store.library`, `aiac.pdp.policy.library`, and `aiac.policy.computation` modules backed by generic Pydantic models. |

### High-level architecture

```
        (𝗞𝗲𝘆𝗰𝗹𝗼𝗮𝗸 𝗔𝗣𝗜)       (𝗞𝘂𝗯𝗲𝗿𝗻𝗲𝘁𝗲𝘀 𝗖𝗥 𝗔𝗣𝗜)
               ▲                      ▲
               │                      |
    (𝘶𝘴𝘦𝘳𝘴, 𝘳𝘰𝘭𝘦𝘴, 𝘤𝘭𝘪𝘦𝘯𝘵𝘴)    (𝘈𝘶𝘵𝘩𝘰𝘳𝘪𝘻𝘢𝘵𝘪𝘰𝘯𝘗𝘰𝘭𝘪𝘤𝘺 𝘊𝘙)
┌──────────────┼──────────────────────┼───────────────────┐
│  Rossoctl Interface Pod             │                   │
│              │                      │                   │
│      ┌───────┴──────┐      ┌────────┴───────┐           │
│      │  IdP Config  │      │  PDP Policy    │           │
│      │  Service     │      │  Writer (OPA)  │           │
│      └──────────────┘      └────────────────┘           │
│              ▲                      ▲                   │
└──────────────┼──────────────────────┼───────────────────┘
               │                      │
             ┌─┼──────────────────────┘
             │ │
             │ │   ┌──────────────────────────────────────┐
             │ │   │  Policy Model Store Pod              │
             │ │   │                                      │
             │ │   │  ┌───────────────────────────────┐   │
             │ │   │  │  Policy Model Store Service   │   │
             │ │   │  │                               │   │
             │ │   │  │     (SQLite policy.db)        │   │
             │ │   │  └───────────────────────────────┘   │
             │ │   │                  ▲                   │
             │ │   └──────────────────┼───────────────────┘
             │ │                      │
┌────────────┼─┼──────────────────────┼───────────────────┐  ┌────────────────────────────────┐
│  Agent Pod │ └───────────────────┐  │                   │  │  Event Broker Pod              │
│            │                     │  │                   │  │                                │
│  ┌─────────┴────────────┐   ┌────────────────┐          │  │  ┌──────────────────────────┐  │
│  │ Policy Compute Engn  │◄──│   AIAC Agent   │◄─────────┼──┼──│      NATS JetStream      │  │
│  └──────────────────────┘   └────────────────┘  (𝘯𝘰𝘵𝘪𝘧𝘺) │  │  └──────────────────────────┘  │
│                                     │                   │  │         ▲              ▲       │
│                                     │                   │  │         │              │       │
└─────────────────────────────────────┼───────────────────┘  └─────────┼──────────────┼───────┘
                                      │                            (𝘱𝘶𝘣𝘭𝘪𝘴𝘩)        (𝘱𝘶𝘣𝘭𝘪𝘴𝘩)
┌─────────────────────────────────────┼───────────────────┐            │              │
│  Policy / Domain Knowledge RAG Pod  │                   │       (𝗞𝗲𝘆𝗰𝗹𝗼𝗮𝗸 𝗦𝗣𝗜)  (𝗥𝗔𝗚 𝗜𝗻𝗴𝗲𝘀𝘁)
│                                     ▼                   │
│  ┌─────────────────────┐   ┌─────────────────────────┐  │
│  │ RAG Ingest Service  │──►│ ChromaDB (vector store) │  │
│  └──────────┬──────────┘   └─────────────────────────┘  │
│             │ (verify)                   ▲ (context)    │
│             ▼                            │              │
│  ┌─────────────────────────┐             │              │
│  │ Policy Guardrails Agent │─────────────┘              │
│  └─────────────────────────┘                            │
└─────────────────────────────────────────────────────────┘
```

All inter-pod traffic is Kubernetes ClusterIP. External access is exclusively via
`kubectl port-forward` (operator/developer) or NATS publish (Keycloak SPI, RAG Ingest).

### Call Flows

**Status: not built yet** — the ChromaDB steps in the flows below. The Agent reads the policy from
`AIAC_POLICY_FILE` (default `/etc/aiac/policy.md`).

#### UC-1a · Service On-boarding (`aiac.apply.service.{id}`)

```
 Keycloak SPI
      │  CLIENT_CREATED
      │ 1. after the Keycloak commit (D33): publish aiac.apply.service.{id}
      ▼
 NATS JetStream
      │  (durable consumer, at-least-once delivery)
      │ 2. deliver event
      ▼
 AIAC Agent
      │ 3. get_service(id) ──► IdP Configuration Service ──► Keycloak Admin REST (a 404 is read again for a bounded time, D33)
      │    then the precondition checks (D30): sidecar #1, namespace pipeline #2, probes #6 ──► Kubernetes API (Deployment rollout, pod, authbridge-runtime-config)
      │    then, for an enabled tool only (a disabled, quarantined tool gets none, C5):
      │    bootstrap(client_id, Tool) ──► Policy Computation Engine ──► PDP Policy Writer
      │    (it writes the tool's CR before Provision, so that discovery through the tool's inbound passes D20)
      │    then Provision: create the roles/scopes, link_subject_scope (D31), set_service_type ──► IdP Configuration Service ──► Keycloak Admin REST
      │ 4. GET /services, /roles, /scopes, /subjects, /subjects/{id}/assignments ──► IdP Configuration Service ──► Keycloak Admin REST
      │ 5. GET /services/{id}/roles, /services/{id}/scopes ──► IdP Configuration Service ──► Keycloak Admin REST
      │ 6. semantic query (policy + domain knowledge)      ──► ChromaDB
      │ 7. [LLM] compute list[PolicyRule] for new service (inbound + outbound rules)
      │ 8. [LLM] validate policy rules against retrieved policy (second pass)
      │ 9. compute_and_apply(rules, focus_service)  ──► Policy Computation Engine
      │         ├── get_services, get_roles (D32)                ──► IdP Configuration Service
      │         ├── get_service_policy / get_service_policies_by_role / apply_service_policy ──► Policy Model Store
      │         │     (the focus SPM is stored also when it has zero rules, D21)
      │         ├── build the policy model for the affected services (D23)
      │         └── apply_policy(policy model)                   ──► PDP Policy Writer ──► AuthorizationPolicy CRs (one per affected service)
      │ 10. on success: re-enable the client                     ──► IdP Configuration Service
      │     on a 404 after the wait (step 3): raise ServiceNotVisibleError (502). Nothing has changed yet.
      │     The consumer naks it with a delay (D33); the HTTP route gives 502.
      │     on an agent AgentCard that is not Synced=True after the card wait (step 3, Provision):
      │     raise AgentCardNotReadyError (502). Provision has written nothing yet: no rollback.
      │     The consumer naks it with the same delay; the HTTP route gives 502.
      │     on a rollout that is not complete, or no labelled pod, after the pod wait of the checks (step 3):
      │     raise WorkloadNotReadyError (502). Nothing has changed yet. The consumer naks it with the same delay.
      │     on a failed check (step 3): raise the error. Nothing has changed yet: no rollback, no disable, no quarantine.
      │     A failed check is permanent: the consumer sends it to the DLQ at the first delivery (the HTTP route gives 409).
      │     on a Kubernetes API failure or an invalid type label in the checks, or on a Provision failure
      │     (step 3; for example the discovery of a tool, a role or scope write, link_subject_scope or
      │     set_service_type; then no type is set): HTTPException(502). It is not a build failure: no rollback,
      │     no disable, no quarantine. The roles and scopes that the failed Provision created stay, and the next
      │     run reuses them by name. The HTTP route gives 502. The consumer leaves the message unacked
      │     (redelivery after AckWait); it goes to the DLQ at MAX_DELIVER.
      │     on a failure that runs no quarantine, after the bootstrap of a tool (a Provision failure, a build error
      │     that is not a rollback error, or a failed compute_and_apply in step 9): the Orchestrator calls
      │     drop_bootstrap, which deletes the bootstrap CR if the tool has no stored SPM, then raises the error.
      │     An agent, or a tool that got no bootstrap, has no bootstrap CR: there is no drop_bootstrap call.
      │     on a bootstrap failure (step 3): the error propagates (the HTTP route gives 500). Provision has not
      │     run: no rollback, no disable, no quarantine. The consumer leaves the message unacked, as above.
      │     on a build failure (steps 7-8; step 9 does not run): delete the roles/scopes this run created, disable the
      │     client, quarantine(client_id) ──► Policy Computation Engine (it deletes the service's CR), then raise the error.
      │ 11. ACK message
      ▼
 NATS JetStream  (message removed from pending)
```

The checks #1, #2 and #6 run for every service, agent or tool. Detail:
[components/aiac-agent/uc1-service-onboarding.md](components/aiac-agent/uc1-service-onboarding.md).

Each role that Provision maps to the service account of an agent gives a realm role-mapping event,
so the SPI also publishes `aiac.apply.role-members.{role-id}` (D32, see the flow below). For a new
role, this event changes no decision. For a reused (shared) role, it renders again the CRs that use
the role, so the new holder gets the grants of the role at once (see
[Role members · a new render](#role-members--a-new-render-aiacapplyrole-membersrole-id)).
A re-onboarding that lifts a quarantine does not depend on that event: its `compute_and_apply` run
puts the service back in the CRs of a shared role that stayed mapped (D32 (b)).

#### UC-1b · Role On-boarding (`aiac.apply.role.{name}`)

**Status: not built yet** — the Role sub-agent is a stub that returns no rules.

```
 Keycloak SPI
      │  REALM_ROLE / CLIENT_ROLE  CREATE or UPDATE
      │ 1. after the Keycloak commit (D33): publish aiac.apply.role.{name} (the name percent-encoded)
      ▼
 NATS JetStream
      │ 2. deliver event
      ▼
 AIAC Agent
      │ 3. GET /roles, /services, /scopes, /subjects, /subjects/{id}/assignments ──► IdP Configuration Service ──► Keycloak Admin REST
      │ 4. semantic query (policy + domain knowledge) ──► ChromaDB
      │ 5. [LLM] compute list[PolicyRule] delta for all services affected by the role change
      │ 6. [LLM] validate policy rules against retrieved policy (second pass)
      │ 7. compute_and_apply(rules)  ──► Policy Computation Engine
      │         ├── get_services, get_roles (D32)                ──► IdP Configuration Service
      │         ├── get_service_policy / get_service_policies_by_role / apply_service_policy ──► Policy Model Store
      │         ├── build the policy model for the affected services (D23)
      │         └── apply_policy(policy model)                   ──► PDP Policy Writer ──► AuthorizationPolicy CRs (one per affected service)
      │ 8. ACK message
      ▼
 NATS JetStream  (message removed from pending)
```

#### Role members · a new render (`aiac.apply.role-members.{role-id}`)

**Status: deployed** — the AIAC Agent parts (the consumer, the route and the PCE `rerender_role`)
and the SPI listener (`keycloak-spi/`, which CI builds as the image `aiac-keycloak-event-listener`) are
in this repo. Since 2026-10-08 the platform Keycloak runs the image
`localhost/aiac-keycloak-event-listener:26.5.2-spi-d32` (the listener on Keycloak 26.5.2), so the
SPI publishes `aiac.apply.role-members.*`. The image and `NATS_URL` were set with `kubectl`, not
through the Keycloak deployment chart (outside this repo). So a `helm upgrade` of that chart puts
back the stock image, and then nothing publishes the subject (see
[keycloak-spi/README.md → Install](../../keycloak-spi/README.md#install)). A lost event (or no
publisher) gets to the CRs only through the resync at each Controller start (D28),
`POST /apply/role-members/{role_id}`, or a later PCE run that touches an SPM that uses the role (for
example a `compute_and_apply`, a quarantine or a decommission; each one renders with the current
holders, D32 (b) and (d)). See [components/event-broker.md](components/event-broker.md#subjects).

A user or an agent service account gets or loses a realm role. This changes who holds the role, not
the policy, so there is no PRB run and no SPM write (D32).

```
 Keycloak SPI
      │  REALM_ROLE_MAPPING CREATE / DELETE  (users/{user-id}/role-mappings/realm)
      │ 1. after the Keycloak commit (D33): publish aiac.apply.role-members.{role-id},
      │    one for each role in the event representation
      ▼
 NATS JetStream
      │ 2. deliver event
      ▼
 AIAC Agent (NATS consumer)
      │ 3. rerender_role(role_id)  ──► Policy Computation Engine (holds _pce_lock; no PRB run, no SPM write)
      │         ├── get_services, get_roles (D32)                ──► IdP Configuration Service
      │         ├── get_service_policies_by_role                 ──► Policy Model Store
      │         ├── build the policy model with the current holders
      │         └── apply_policy(policy model)                   ──► PDP Policy Writer ──► AuthorizationPolicy CRs (the CRs that use the role)
      │ 4. ACK message
      ▼
 NATS JetStream  (message removed from pending)
```

The PCE writes the live SPMs that `get_service_policies_by_role` gives, and it makes no call when
there is none. The operator route `POST /apply/role-members/{role_id}` calls the same `rerender_role`.
The SPI publish is at most once (D33). The resync at the next Controller start repairs a lost event
(D28). Detail:
[components/policy-computation-engine.md](components/policy-computation-engine.md) and
[components/event-broker.md](components/event-broker.md).

#### UC-2a · Incremental Policy Update (`aiac.apply.policy.build`)

**Status: not built yet** — the Build sub-agent is a stub that returns no rules. The RAG Ingest
Service and the Policy Guardrails Agent are not built.

```
 Operator
      │ 1. POST /ingest/policy/{text|file|url}
      ▼
 RAG Ingest Service
      │ 2. verify document (pre-flight, all-or-nothing) ──► Policy Guardrails Agent
      │ 3. upsert documents ──► ChromaDB
      │ 4. publish aiac.apply.policy.build
      ▼
 NATS JetStream
      │ 5. deliver event
      ▼
 AIAC Agent
      │ 6. GET /roles, /services, /scopes, /subjects, /subjects/{id}/assignments ──► IdP Configuration Service ──► Keycloak Admin REST
      │ 7. retrieve full policy context        ──► ChromaDB
      │ 8. [LLM] compute list[PolicyRule] delta against the current policy state (Policy Model Store)
      │ 9. compute_and_apply(rules)  ──► Policy Computation Engine
      │         ├── get_services, get_roles (D32)                ──► IdP Configuration Service
      │         ├── get_service_policy / get_service_policies_by_role / apply_service_policy ──► Policy Model Store
      │         ├── build the policy model for the affected services (D23)
      │         └── apply_policy(policy model)                   ──► PDP Policy Writer ──► AuthorizationPolicy CRs (one per affected service)
      │ 10. ACK message
      ▼
 NATS JetStream  (message removed from pending)
```

#### UC-2b · Full Rebuild (`POST /apply/policy/rebuild`, operator-only)

**Status: not built yet** — the Rebuild sub-agent is a stub that returns no rules. Steps 2 and 7
do not occur: no code calls them.

The rebuild does not start with `DELETE /policy`. Under D20 that delete would deny every managed
pod until the new CRs exist. The rebuild ends with `PUT /policy` instead (D28a).

Open issue: a store clear before the `PUT /policy` removes the CR of every
service that the rebuild gives no rules. See [components/aiac-agent/uc2-policy-update.md](components/aiac-agent/uc2-policy-update.md).

```
 Operator
      │ 1. POST /apply/policy/rebuild  (kubectl port-forward → Agent pod)
      ▼
 AIAC Agent
      │ 2. DELETE /policy/services      (clear Policy Model Store)         ──► Policy Model Store
      │ 3. GET /roles, /services        (read fresh entity state)    ──► IdP Configuration Service ──► Keycloak Admin REST
      │ 4. retrieve full policy context                              ──► ChromaDB
      │ 5. [LLM] compute complete list[PolicyRule] from scratch
      │ 6. compute_and_apply(rules)  ──► Policy Computation Engine
      │         ├── get_services, get_roles (D32)                ──► IdP Configuration Service
      │         ├── get_service_policy / get_service_policies_by_role / apply_service_policy ──► Policy Model Store
      │         ├── build the policy model for the affected services (D23)
      │         └── apply_policy(policy model)                   ──► PDP Policy Writer ──► AuthorizationPolicy CRs (one per affected service)
      │ 7. replace_policy(full policy model), through the PCE
      │         └── PUT /policy                                  ──► PDP Policy Writer ──► AuthorizationPolicy CRs (every managed
      │                                                               service; every other AIAC CR is deleted)
      ▼
 (synchronous HTTP response to operator)
```

### Component dependencies

| Component | Called by | Calls | Returns |
|-----------|-----------|-------|---------|
| IdP Configuration Service (in Rossoctl Interface Pod) | `aiac.idp.configuration.api` | Keycloak Admin REST API | Raw Keycloak JSON (generic endpoint names) |
| PDP Policy Writer — OPA (in Rossoctl Interface Pod) | `aiac.pdp.policy.library` | Kubernetes CRs (`AuthorizationPolicy`, one per managed service) | 204 on success |
| Policy Model Store (StatefulSet `aiac-policy-model-store`) | `aiac.policy.model_store.library` | SQLite (`service_policies` table, in-memory cache) | `ServicePolicyModel` (or a list: by role, or every SPM when there is no `role`) on read; 204 on write |
| Policy Computation Engine (`aiac.policy.computation`) | AIAC Agent Controller (HTTP routes, NATS consumer, the resync at start); UC-1 Orchestrator (`compute_and_apply`, `bootstrap`, `drop_bootstrap`, `quarantine`) | `aiac.idp.configuration.api`, `aiac.policy.model_store.library`, `aiac.pdp.policy.library` | `None` on success; exceptions logged and re-raised (propagate to the caller) |
| `aiac.idp.configuration.models` | `aiac.idp.configuration.api`, `aiac.policy.model`, AIAC Agent | — | Pydantic model definitions for IdP entities (Subject, Role, Service, Scope) |
| `aiac.idp.configuration.api` | AIAC Agent, Policy Computation Engine, Python scripts | IdP Configuration Service (HTTP) | Typed Pydantic instances (reads and writes IdP configuration entities) |
| `aiac.policy.model` | `aiac.pdp.policy.library`, `aiac.policy.model_store.library`, `aiac.policy.computation`, AIAC Agent | — | Pydantic model definitions for policy entities (PolicyRule, RuleEffect, ServicePolicyModel, PolicyModel); the shared inbound projection `project_inbound`; `RoleHolders`, the current holders of each role (D32) |
| `aiac.pdp.policy.library` | `aiac.policy.computation` | PDP Policy Writer — OPA (HTTP) | None (writes Rego policy rules to the per-service AuthorizationPolicy CRs) |
| `aiac.policy.model_store.library` | `aiac.policy.computation`; UC-1 Service Policy Builder (read-only, `cross_service.py`) | Policy Model Store (HTTP) | `ServicePolicyModel` (a fresh empty SPM on 404) / `list[ServicePolicyModel]` on read; None on write/delete |
| ChromaDB **(not built yet)** | RAG Ingest Service (writes), Policy Guardrails Agent (reads, context), AIAC Agent (reads) | — | Policy and domain knowledge vectors |
| RAG Ingest Service **(not built yet)** | Developer (via `kubectl port-forward`) | ChromaDB, Policy Guardrails Agent, Embedding API, Event Broker | — |
| Policy Guardrails Agent (in RAG Pod) **(not built yet)** | RAG Ingest Service | ChromaDB (context reads) | Verdict per document — contract TBD |
| Event Broker (NATS JetStream) | Keycloak SPI listener, RAG Ingest Service (publishers); AIAC Agent consumer (DLQ republish) | — | Durable event delivery to AIAC Agent; DLQ on max retries |
| AIAC Agent | Event Broker (NATS consumer), operator (`/apply/policy/rebuild` and `/apply/offboard/{service_id}` HTTP direct; `/apply/role-members/{role_id}` to repair a lost role-mapping event, D32; `/apply/service/{service_id}` to start an onboarding by hand after a lost or dead-lettered event, D33) | Service Onboarding Orchestrator, Policy Update / Role Update / Service Offboarding handlers → `aiac.idp.configuration.api`, `aiac.policy.computation`, `aiac.policy.model_store.library` (read-only), ChromaDB (not built yet; the policy comes from `AIAC_POLICY_FILE`), LLM API, Kubernetes API | Rego policy written to the per-service AuthorizationPolicy CRs; structured policy written to Policy Model Store (SQLite); provisioned service permissions/scopes (onboarding) |

### Key architectural decisions

- **Stateless PDP services are co-located in the Rossoctl Interface Pod; the stateful Policy Model Store is separate.** IdP Configuration Service and PDP Policy Writer run as two containers in the Interface Pod, sharing a Kubernetes ServiceAccount. The Policy Model Store is a dedicated single-replica StatefulSet (`aiac-policy-model-store`) with its own PVC — decoupled from the Interface Pod's restart lifecycle. Three ClusterIP Services (`aiac-pdp-config-service:7071`, `aiac-pdp-policy-service:7072`, `aiac-policy-model-store-service:7074`) provide stable addressing.
- **Policy Computation Engine is a library, not a service.** `aiac.policy.computation` runs in-process within the AIAC Agent pod. It requires no Kubernetes deployment, no container image, and no ClusterIP Service. The Controller calls `compute_and_apply(rules, override)` directly (UC1: the Orchestrator's `onboard_and_apply`).
- **One CR per managed service + one SQLite store, distinct owners, distinct purposes.** The Policy Model Store owns a SQLite `service_policies` table (backed by a 1 Gi RWO PVC). The table holds one `ServicePolicyModel` (SPM) per service. The SPMs are the source of truth for policy state, served from an in-memory cache. Each managed service, agent or tool, has one `AuthorizationPolicy` CR, owned by the PDP Policy Writer. The CR holds the two Rego request packages that the writer renders from the service's entry in the policy model. The CR name and namespace come from the service's SPIFFE ID (`identity_ref`: the namespace and the ServiceAccount). The two services have no dependency on each other; both are driven by the PCE via their respective libraries.
- **The callee decides (D34).** Each callee, agent or tool, checks the access to itself in its own inbound OPA, from its own CR. The outbound request package of every service is a pass-through (D24). See [§3 Where OPA checks the access](#where-opa-checks-the-access).
- **The render input is the stored SPMs (D18).** The policy model holds the SPMs, and the store keeps only the SPMs. The read-only Controller route `GET /policy/services/{service_id:path}` returns the policy model with only the entry of that service, for tests and debugging. It returns `404` if the service has no SPM. See [components/aiac-agent.md](components/aiac-agent.md).
- **The policy model is a list of SPMs (D18a).** `PolicyModel` has one field, `services: list[ServicePolicyModel]`: one stored SPM for each callee. It is the deploy input that the PCE gives to the PDP Policy Writer, and the body of `POST /policy` and `PUT /policy`. Every caller builds `PolicyModel(services=[...])`. A body with no `services` gets `422`, and the writer writes nothing. The model ignores an unknown field (`extra="ignore"`). See [components/policy-model.md](components/policy-model.md).
- **One shared inbound projection (D18b).** `project_inbound(spm)` in `aiac.policy.model` splits the inbound edges of one SPM into the user gate and the calling-agent gate (by `role.kind` and by effect). It also builds the identity maps. The writer uses it for the inbound of each SPM: it projects one SPM and does no join.
- **The writer API (D18c).** `POST /policy` upserts one CR per entry. `PUT /policy` upserts every entry, then deletes every other CR that has the managed-by label. `DELETE /policy/services/{service_id:path}` deletes the CR of one service, and a `404` counts as success. `DELETE /policy` deletes every AIAC CR. The PDP library has `apply_policy(model)`, `replace_policy(model)`, `delete_service_cr(service_id)` and `delete_policy()`. `spec.policies` is atomic under server-side apply, so one write replaces the whole list. See [components/pdp-policy-writer-opa.md](components/pdp-policy-writer-opa.md) and [components/library-pdp-policy.md](components/library-pdp-policy.md).
- **A pod that has no client CR is denied (D20).** In an AIAC setup, the two request packages of the global combiner (the `default` CR in the bundle-service namespace) have no `client_ok if not <client package>` rule. The response packages keep the default. Other setups keep today's combiner. So every managed service gets a CR, and the quarantine and the decommission delete the CR. §8 gives the chart value.
- **The pass-through packages (D24).** The outbound request package of every service, tools included, is a pass-through, because the callee decides. The pass-through packages are the only ALLOW packages (D25).
- **A tool's inbound checks each MCP tool (D26).** The tool's inbound checks each `tools/call` by `input.mcp.params.name`. A call passes only when the user gate and the calling-agent gate allow it and no deny vetoes it. `initialize`, `notifications/initialized`, `ping` and `tools/list` pass only when at least one tool of this service passes that check for the request. These four session methods also pass for the tool's own client (the self-discovery rule: `input.identity.client_id` equals the tool's clientId), so that UC-1 discovery can list the tools; `tools/call` never passes this way. Every other MCP method is denied.
- **An agent's inbound is agent-level (D26a).** A call to an agent passes only when the user (`input.identity.subject`) holds an allow on any scope of the agent, the calling agent (`input.identity.client_id`) holds an allow on any scope of the agent (a request with no `client_id`, or from a platform client such as `rossoctl`, passes this gate), and neither gate has a matching deny. The OPA input has no skill ID, and A2A requests have no standard skill field. This is a known limit.
- **No request without identity passes (D27).** A rules-based inbound package needs a subject that holds a role (the self-discovery rule of a tool needs the tool's own client ID from the token). So the callees must use `tcpSocket` or `exec` probes, and the proxy denies the A2A agent card and `/metrics` (known limits).
- **A resync at every Controller start (D28).** The resync holds the PCE lock (D22). First, the PCE calls `PUT /policy` with the full policy model: every live service that has a stored SPM (a disabled service, or one that is absent from the IdP catalog, is left out). This also deletes each AIAC CR whose service is not in the model. Then the PCE quarantines each disabled service that still has an SPM. Onboardings wait on the lock. If the resync fails, the Controller stops. See [components/policy-computation-engine.md](components/policy-computation-engine.md).
- **The rebuild ends with `PUT /policy` (D28a).** The UC-2b rebuild does not start with `DELETE /policy`, so there is no deny window under D20. **Status: not built yet** — `rebuild.py` is a stub.
- **Precondition checks (D30).** At each start, the Controller reads the `default` CR in the bundle-service namespace. If the combiner does not deny a missing client CR (#4), the Controller stops. At each onboarding, the checks run first, before Provision and the PRB: the pod has the AuthBridge sidecar (#1); the namespace inbound pipeline has `jwt-validation` and `opa`, and also `mcp-parser` for a tool (#2); no app container has an `httpGet` probe (#6). `jwt-validation` is the only plugin that validates the token and sets `input.identity`. The checks #1, #2 and #6 cover every service, agent or tool. A required plugin counts only when it enforces: an entry with `on_error: off` (cortex does not run it) or `on_error: observe` (cortex ignores its Reject) fails #2. A failed check raises `EnforcementPreconditionError`. This error is permanent (the consumer sends it to the DLQ at the first delivery). It is not a rollback error: the checks run first, so nothing has changed yet, and there is no rollback, no client disable and no quarantine. A first onboarding then has no CR, so D20 denies the service where its inbound pipeline has `opa`; an onboarded service keeps its policy. It gives HTTP `409` with a body that names each failed check. After a fix, the operator starts the onboarding again. #3 (no direct path to the app port) is documented only. See [components/aiac-agent/uc1-service-onboarding.md](components/aiac-agent/uc1-service-onboarding.md).
- **The subject is the username on every leg (D31).** Every user token that reaches an AIAC-managed agent or tool has `sub` = the username, because the CRs key users by username. The rule has one source: the client scope `aiac-username-sub` and its mapper `username-to-sub` (`username` → claim `sub`). AIAC links the scope as a default scope to two sets of clients. (1) The platform login clients, so that the login token has `sub` = the username. The setting `PLATFORM_SOURCE_CLIENTS` (the `aiac-pdp-config` ConfigMap, default `rossoctl`) names them. It is the same setting, with the same meaning, as the platform bypass clients of the PDP Policy Writer. (2) The client of each onboarded service, so that the exchanged token has `sub` = the username. The Keycloak standard token exchange (V2) applies only the scopes of the requester (the agent client), so the link on a login client never reaches an exchanged token. At each onboarding, Provision links `aiac-username-sub` as a default scope to the client of the service, agent or tool, before `set_service_type`, so before `compute_and_apply` writes the CR from the rules. The bootstrap CR of a tool comes earlier: at a first onboarding it grants no user; at a re-onboarding, it renders the stored rules with the current holders (D32), so it grants only what the stored SPM already grants. The IdP Configuration Service creates the scope and its mapper if they are not there, and changes a wrong `username-to-sub` mapper back (`POST /services/{id}/subject-scope`, idempotent), so a deleted scope comes back at the next onboarding. AIAC links the scope to the configured platform login clients (`PLATFORM_SOURCE_CLIENTS`, default `rossoctl`) at IdP Configuration Service startup and at each onboarding. The startup link needs `KEYCLOAK_REALM`. A startup failure (for example, Keycloak is not ready) does not stop the service, and the next onboarding makes the link. A login client that is not in the realm is not an error. AIAC adds no client mapper to a login client and never makes the scope a realm default scope. The scope has no `aiac.managed` marker. It is linked to many clients, so a marker would make the scope an own scope of each linked service (in the policy model and in the PRB candidates). The scope is not in the created-manifest, so the rollback, the quarantine and the offboarding never delete it. Precondition: usernames are unique, cannot change and are never used again (§8). Option C (AuthBridge takes the subject from another claim, `subject_claim`) is a later step. It gives the same username, so AIAC can then remove the scope, also from the login clients, with no policy change. Rejected: option A (`sub` = the Keycloak user ID everywhere: user IDs in the `actorIds` of the IdP Configuration Service, a store migration, UUIDs in the CRs and the logs, and a change of the shared login client); a realm default scope (it gets to clients that AIAC does not manage); the mapper on the audience scopes of the operator (it applies only when the exchange request names the scope, and `token-exchange-aiac` sends none); a map from user ID to username in the Rego. If the username precondition (§8) cannot be guaranteed, use option A. See [analysis/user-subject-across-token-exchange.md](../analysis/user-subject-across-token-exchange.md) and [components/idp-configuration-service.md](components/idp-configuration-service.md).
- **A realm is a tenant, and one policy covers the whole realm (D32).** To isolate tenants, use separate Keycloak realms. AIAC gives no isolation between namespaces in one realm. The role-to-scope match comes from one policy, common to all AIAC-managed services in the realm, across namespaces. So it is correct that two services share a role or a scope with a close or similar meaning. For example, `team1/github-tool` and `team2/github-tool` share the scope `github-tool.source-read`, and `team1/github-agent` and `team2/github-agent` share the role `github-agent.source_operations`. In one namespace, Provision does not share a role by itself (two workloads cannot have the same name), but an admin can assign the role to the service account of a second agent in Keycloak. The decision has eight parts. (a) The names and the reuse do not change. Provision names each role and scope `<workload>.<tool|skill>`, and `create_service_scope` / `create_service_role` reuse an object of the same name. When the description of the reused object is not the same as the new description, the library logs a warning and does not update Keycloak, so a policy decision does not change silently. When two services provision the same new name at the same time, Keycloak answers `409` to the second create. The library takes that `409` as reuse (it reads the object again by name), so the race does not fail the Provision (REJ-02). The library returns that object with `created` = `False`, so it is not in the created-manifest of the second run, and the rollback of the second run does not delete it. Agent roles stay realm roles, because a client role cannot be shared (issue 1.7 stays separate). (b) A shared object is deleted only when its last owner goes. `DELETE /services/{id}/scopes/{scope_id}` deletes the scope only when the owner index shows no other client, and `DELETE /services/{id}/roles/{role_id}` deletes the role only when it has no other member. In the PCE, `_remove_footprint` (quarantine and decommission) keeps a role that another service in the catalog still holds (`held_elsewhere`), and renders again the CRs that have an edge of that role, with the current holders and with no store write, so the removed holder leaves them at once (a client delete gives no role-mapping event). A decommission renders again every CR that has an edge that can still name `X`, not only the CRs of the roles in `SPM(X).owned_roles`. Such an edge is an edge of an agent role (a role that a service in the catalog holds, or an `Agent`-kind edge), or an edge whose role has no holder now (a role that only `X` held, also one stored with `kind=User`, for example a child of a composite role). The reason: `X` is gone from the IdP, and an admin can map a role to `X` after `SPM(X)` was last written (the role-members event writes no SPM). Every live service whose SPM has such an edge is redeployed with the current holders and is not written. An SPM with only edges of user roles that have members is not redeployed (Assumption 1: such a role cannot name a service). The decommission purges only the roles of `SPM(X)` that no other service holds. A removal (decommission or quarantine) changes the store last: first the CR delete of `X` and the redeploy, then the writes of the purged SPMs, and last the delete of `SPM(X)`. So a removal that fails part way keeps `SPM(X)`, and its retry (or, for a quarantine, the resync) does the whole teardown again. The successful re-onboarding that lifts a quarantine deploys these CRs again in the same `apply_policy` call, with the service as a holder again: the quarantine did not write these SPMs, so their stored holders can still name the service, and the stale-holders check (see (d)) does not find them. The lift writes those of these SPMs whose stored holders are stale, so their snapshot names the holders that their CR names. The PCE calls the re-enable of the client (`reenable_service`, the `on_applied` of the run) under its lock, after a lift that succeeds, so no other PCE operation reads the client as disabled between the lift and the re-enable. A decommission is not lifted: a new client with the same clientId is an enabled service, so its onboarding does not deploy these CRs again (see the known limits below). (c) Assumption 2 ("an `aiac.managed` scope has exactly one owner") and its check are removed. A shared scope is valid. `GET /services/{id}/scopes` gives each owner its own copy of the scope, with `Scope.serviceId` = that owner, and the PCE routes each copy to the SPM of its owner. The check never fired on a live system (the Keycloak default-scope list has only `id` and `name`), and if it fired, its `409` would stop every catalog read in the realm. The PRB prompt lists a shared scope once, and the rule assembly gives one rule for each copy. Each copy keeps its own user rules up to the CR: the CR of each copy renders its own SPM. (d) The role holders come from the current IdP data at render time, not from the `actorIds` copy in the stored edge. The stored `actorIds` are only a snapshot: before D32, a shared role kept only the holder of the copy that came first, and a user who lost a role kept access. One pure module, `RoleHolders` (`aiac.policy.model.holders`), gives the holders. The PCE builds it one time for each operation (under the PCE lock, D22, for each operation that writes; the read model `policy_model_for` takes no lock) and applies it to each SPM that it reads from the store and to each input rule, before the routing guard. A run deploys every SPM that it touches: an SPM that it routes a rule to (also a duplicate rule), an SPM that it purges under override, and the focus SPM, changed or not. When the stored holders of a touched SPM are not the current ones, the run also writes that SPM. The holders of an `Agent`-kind role are the live services (in the catalog and enabled; the focus service counts as live) whose roles contain the role. The holders of a `User`-kind role are the direct members that `GET /roles` gives now. The catalog decides the kind: a role that a service in the catalog holds (enabled or not) is an agent role, also when the stored edge carries `kind=User` (a child of a composite role does). Assumption 1 makes this safe. A role that `GET /roles` does not list has no holder (fail closed). The store schema does not change. (e) So the read rule of the PCE is relaxed: the PCE reads `get_services()` and also `get_roles()` (the current members of the user roles). The reason: a membership change changes who holds a role, not the policy (role → scope). It needs no PRB run, only a new render of the CRs that use the role, and the render must know the current members. The PCE still never reads `get_subjects()`. (f) The routing guard keeps a rule when the scope owner is live and, for an `Agent`-kind role, at least one current holder is live. Before, every `actorIds` owner had to be live, but a shared role is also the grant of its other holders. (g) The trigger is a role-mapping event. The Keycloak SPI maps the admin event `REALM_ROLE_MAPPING` (`CREATE` or `DELETE`, on `users/{user-id}/role-mappings/realm`, for users and for agent service accounts) and publishes `aiac.apply.role-members.{role-id}` for each role in the event representation, after the commit (D33). The Controller calls the PCE `rerender_role(role_id)`: it renders again the CRs that use the role, with the current holders, with no PRB run and no SPM write. The operator route `POST /apply/role-members/{role_id}` calls the same function. Provision's own role mapping also gives the event, so a new holder of a shared role gets the grants at once (see the status note under [Role members · a new render](#role-members--a-new-render-aiacapplyrole-membersrole-id)). The unmap of a rollback (only the roles that the run created) also gives the event. A reused shared role stays mapped to the disabled client, and the quarantine renders its CRs again without it (see (b)). A new role has no SPM edge, so its event changes no decision. The resync and the other render paths (`compute_and_apply`, `quarantine`, `decommission`, `bootstrap`, `policy_model_for`) also use the current holders, so the next Controller start repairs a missed event. (h) Self-mapping is allowed. The UC-1 build takes its candidates from the other services, by owner service (the service that holds the role, or the `Scope.serviceId` of the copy), not by role id or scope id. So a shared role that the focus service holds is also a candidate role, through its other holder, and the copy of a shared scope that another service owns is in the other scopes. Thus the PRB can map a role onto a scope that one of the holders of the role owns: the scope-focal pass of an own scope (`build_scope_rules`) can get a shared role that the focus service holds, and the role-focal pass of a shared own role (`build_role_rules`) gets the scopes of its other holders. The role-focal pass of an own role also gets the copy of a shared scope that another service owns, also when the focus service owns a copy of the same scope; that rule goes only to the SPM of the other owner. No filter removes such a pair, at build time or at render time. The PCE renders the current holders of the role (see (d)), so a grant on such a pair also lets that holder call its own scope. This agrees with the realm-wide policy: the policy grants the role, and each holder of the role gets the grant. A role or a scope that only the focus service has is still not a candidate. The former UC-1 self-mapping invariant (no own role mapped onto an own scope) is removed (see [components/aiac-agent/uc1-service-onboarding.md → Shared roles and scopes: self-mapping (D32)](components/aiac-agent/uc1-service-onboarding.md#shared-roles-and-scopes-self-mapping-d32)). Rejected: namespace-qualified names (option A), a loud failure on reuse (option B), A and B together (option C), and client roles with client-owned scopes (option D). Each of them prevents the sharing that the realm-wide policy needs. See [components/policy-computation-engine.md](components/policy-computation-engine.md#role-holders-at-render-time-d32), [components/policy-model.md](components/policy-model.md), [components/idp-configuration-service.md](components/idp-configuration-service.md#shared-roles-and-scopes-d32), [components/library-idp.md](components/library-idp.md), [components/aiac-agent/uc1-service-onboarding.md](components/aiac-agent/uc1-service-onboarding.md), [components/event-broker.md](components/event-broker.md) and [keycloak-spi/README.md](../../keycloak-spi/README.md).
- **The onboarding event comes after the Keycloak commit (D33).** The problem: Keycloak calls the SPI listener inside `AdminEventBuilder.send()`, before it commits the change. So the `aiac.apply.service.{id}` message could come before the commit of the new client, and the first read of the Controller got `404`. The IdP Configuration Service changed that `404` to `502`, the IdP library did not retry it, and the consumer left the message unacked. The onboarding then started only at the NATS redelivery after `AckWait` (600 s). During that time the new agent or tool had no CR, so D20 denied it. The decision has five layers. (a) The SPI publishes after the commit. `onEvent` only queues the subject. One after-completion transaction for each listener-provider instance (Keycloak creates one provider for each `AdminEventBuilder`, in practice one for each admin request) publishes the queued subjects after Keycloak commits. A rollback or a failed commit publishes nothing, so a rolled-back create gives no phantom event. Keycloak commits the main transactions one by one, so if one fails after another one has committed the change, the change can be saved with no event. With no active transaction, the SPI publishes at once. (b) The IdP Configuration Service keeps a Keycloak `404` as `404` on the reads of one service (`GET /services/{id}` and its `/roles`, `/scopes` and `/discovery-token`) and on `GET /roles/{name}/composites` (a sub-read of `get_service`). Other Keycloak errors stay `502`. (c) The IdP library keeps the status. A non-2xx response raises `IdPHTTPError`, a `RuntimeError` subclass with `.status` and `.response`. The library retries a `5xx` or a transport error, up to `UPSTREAM_MAX_RETRIES` retries after the first attempt (2 in the ConfigMap, 3 attempts in all), and does not retry a `4xx`. Before, it retried no HTTP status. (d) Defense in depth: on a `404` at the first read, the Orchestrator (`onboard_and_apply`) reads the service again for a bounded time (`ONBOARD_CLIENT_WAIT_ATTEMPTS` 15 reads, `ONBOARD_CLIENT_WAIT_BACKOFF` 2 s between them, ≈30 s). Then it raises `ServiceNotVisibleError` (`502`). The consumer handles one message at a time, so the budget is short. A `404` cannot tell a new client from a client that does not exist, so an unknown UUID also waits for the full budget. (e) Below `MAX_DELIVER` (5), the consumer naks a `ServiceNotVisibleError` with the delay `AIAC_NOT_VISIBLE_NAK_DELAY_SECONDS` (default 30 s). Each nak uses one delivery. The redelivery after such a nak makes the first read one time, with no wait (`wait_for_client=False`), because the nak delay already gave the client time to become visible. The consumer keeps the stream sequence of each message that it nak'd for this reason, in memory. A redelivery after another failure (for example an LLM timeout and the redelivery after `AckWait`) waits again, so one read does not use up a delivery. After a Controller restart, a redelivery waits again. The consumer naks `WorkloadNotReadyError` (the rollout of the workload is not complete after the pod wait of the precondition checks) and `AgentCardNotReadyError` (an agent's AgentCard is not `Synced=True` after the card wait) with the same delay, but their redelivery waits for the client as usual. The other retryable errors still wait for `AckWait`. `AckWait` stays 600 s, because it is sized for long LLM onboardings. The SPI publish stays core NATS, at most once. The event is lost when Keycloak stops between the commit and the publish, when the listener has no usable NATS connection at that time (it never connected, or the client closed it after its reconnect budget), or in the partial commit above. The operator then starts the onboarding by hand (`POST /apply/service/{uuid}` on the Controller). Rejected: a lower `AckWait` (NATS would redeliver an LLM onboarding that is still running); an outbox in the SPI (a durable store and a relay in Keycloak, for a small loss window that a manual start recovers). See [keycloak-spi/README.md](../../keycloak-spi/README.md#publish-after-the-commit), [components/idp-configuration-service.md](components/idp-configuration-service.md), [components/library-idp.md](components/library-idp.md), [components/aiac-agent/uc1-service-onboarding.md](components/aiac-agent/uc1-service-onboarding.md#the-first-read-waits-for-a-new-client-d33) and [components/aiac-agent.md](components/aiac-agent.md#ack-contract).
- **The outbound exchange has no routes; AIAC wires only default client scopes (D36).** AuthBridge's outbound leg runs `token-exchange-aiac`, which derives the audience from the destination host (`spiffe://<td>/ns/{namespace}/sa/{service}`) and sends no `scope`. AIAC ships no `authproxy-routes`. So a target is granted to a caller only by a **default** client scope of the caller's client, and adding a target is a Keycloak change, with no agent restart: AIAC's overlay sets the plugin's `unknown_audience_ttl` to `0`, so an audience the plugin saw as unknown before the target's client existed is asked again on the next call (the plugin default, 5 minutes, would pass a new target's calls through un-exchanged until a restart of every caller). Why: one route per target in a ConfigMap duplicates what Keycloak already records, and a missing route silently sent a call un-exchanged. Consequences, each recorded where it applies:
  - **No unknown-audience cache (`unknown_audience_ttl: "0"`).** The plugin default remembers an audience with no client for 5 minutes, so a caller that called a target before the target's client existed passes its calls through un-exchanged (the target answers 401) until the cache expires or the caller restarts. AIAC's overlay sets the TTL to `0`, and the wiring check (`k8s/authbridge-pipeline-check.py`) requires a zero duration, so a new target needs no restart of its callers. Cost: one Keycloak token request per call to an in-cluster host that has no client, and a dependency on Keycloak for those calls: during a Keycloak outage such a call gets `503 upstream.token-exchange-failed`, although it never needed an exchange (with the 5-minute default, a warm host would ride out a short outage). AIAC accepts this because its agents call in-cluster hosts with no client rarely: the LLM endpoint and the telemetry collector are outside the cluster, which the plugin never offers to Keycloak (`host_not_in_cluster`). A cluster where agents call such hosts often should weigh it. A restart-free way to drop one cached audience, which would allow the default TTL, needs a cortex change (#253). The test harness and the demo restart no agent (see `docs/testing/uc1-onboarding-pipeline.md`, Testing Decisions).
  - **No bearer is denied (`no_token_policy: deny`).** The plugin default, kept on purpose. `client-credentials` would let any process in the agent pod that sends no `Authorization` reach a target as the agent; nothing in AIAC sends a bearer-less call.
  - **Service name = ServiceAccount name.** The host carries the Service name, so a target whose Service and ServiceAccount differ derives an audience that names no client, and its calls pass through un-exchanged. AIAC's stub `github-tool` meets this. The production `github-tool-mcp` does not yet (rossoctl/cortex#1540, closed by cortex as deferred; #247).
  - **One bridge route, until then (#252).** So that the demo agent's calls to the production `github-tool-mcp` stay exchanged, the outbound leg runs one `token-exchange` entry before `token-exchange-aiac`, with exactly one inline route: `github-tool-mcp` → audience `github-tool`, scopes `openid github-tool-aud`. `default_policy: passthrough`, so every other host goes on, untouched, to `token-exchange-aiac`; `routes.file: /dev/null`, so no `authproxy-routes` ConfigMap is read. The wiring check accepts `token-exchange` only in exactly this form. It asks for `github-tool-aud` only, never `github-full-access` (below). Why a bridge and not a route-less fix: the production tool's client is cortex's, and cortex has deferred the change. Why not a second `token-exchange-aiac` setting: it has no per-host audience override. The bridge is removed when the tool is registered as `…/sa/github-tool-mcp` (#252). `token-exchange-aiac` still sees each bridged call, and asks Keycloak to exchange the bridge's token (audience `github-tool`) for `…/sa/github-tool-mcp`. Keycloak checks the audience first, so while no such client exists it answers "Audience not found" and the call passes on with the bridge's token: one extra token request per call. Once the client exists, the answer depends on github-agent's grant: with no default link to its `agent-<ns>-github-tool-mcp-aud`, a `403` (`audience_not_granted`); with the link, a token for `…/sa/github-tool-mcp`, so the bridge then only adds a hop. A subject token whose `aud` is another client is accepted when its `azp` is the requester, as here (checked on Keycloak 26.5.2). So registering the tool breaks nothing as long as the grant is made, which the demo's WIRE does as soon as the scope exists; the bridge is then only an extra hop, and #252 removes it.
  - **A scope a target reads is not granted as a default scope when it is per-user.** The production tool picks its privileged PAT from `github-full-access`. As a default scope of `github-agent` it would be in every token the agent exchanges, whoever the user is, so AIAC does not grant it: the tool uses its public PAT. A per-user grant needs a mechanism the route-less plugin does not have (rossoctl/cortex#1540).
  - **The operator's realm default audience scopes widen the grant.** The operator makes each `agent-<ns>-<workload>-aud` a realm default scope, so a client created after a target gets that target's audience with no grant step, and the "not granted → 403" case holds only for a caller created first. The target's own inbound OPA still decides each call (D34). Tracked in #248.
  - **Rejected:** keeping `token-exchange` with routes (two sources of truth); `client-credentials` (above); restarting each caller after a new target's client exists, to clear the unknown-audience cache (every caller of every new target needs it, and a restart heuristic cannot tell why a pod last started); a short non-zero `unknown_audience_ttl` (a new target's first calls would still pass through un-exchanged); granting `github-full-access` as a default scope (above); renaming the production tool's Service to `github-tool` (the UC-1 stub owns that name in `team1`).
- **Onboarding waits for readiness by nak, not inside the handler (D35).** **Status: proposed** — the recommendation is not decided. **Built on this branch:** layers 4 and 8. **Partly built, the rest deferred:** layers 1, 2, 3, 6 and 7 (each marks its built part and its deferred part). **Deferred (not built):** layers 5, 9 and 10. This spec makes no claim that a deferred layer is built. Each layer below states the target design; the markers say what the code does. Code side checked against the AIAC commit `a9a377a` (the branch's code), and the rossoctl operator at commit `10dd076` (paths relative to `operator/` in the operator repo; the cluster runs `rossoctl-operator:0.4.0`, and the cited files did not change between `v0.4.0` and `10dd076`). NATS server facts are checked against nats-server `v2.14.0`; the broker image is the floating tag `nats:2.14-alpine`. The problem: the onboarding starts on Keycloak `CLIENT_CREATED`, which comes at the start of a workload's life. The operator's `AgentRuntime` controller writes the `rossoctl.io/type` label onto the pod template (`internal/controller/agentruntime_controller.go:443`, `:452`), which starts a rollout; the client registration controller then creates the Keycloak client (`internal/controller/clientregistration_controller.go:368`, the event), writes the credentials Secret (`:402`) and patches the template again (`:406`), which starts the final rollout. The facts that the onboarding needs come later: the final rollout is complete, the agent's AgentCard is `Synced=True`, the tool's MCP manifest is not empty and its OPA has loaded the bootstrap CR (bundle poll 10-120 s). Today the Controller polls for each fact inside the NATS handler, and the consumer handles one message at a time (nats-py awaits each callback before it takes the next message). The sleeps per delivery are: `CLIENT_WAIT` 28 s, the pod and rollout wait `_LABEL_WAIT` 58 s, the card wait `_CARD_WAIT` 28 s, the tool's `AIAC_MCP_DISCOVERY_READY_TIMEOUT` about 180 s and `_MCP_WAIT` 58 s. So one slow agent blocks every other message for about 114 s, and one slow tool for about 324 s, plus LLM time. The not-ready errors (`ServiceNotVisibleError`, `WorkloadNotReadyError`, `AgentCardNotReadyError`) are nak'd with a 30 s delay and use the same 5 deliveries as the real failures, so a workload that is ready late goes to the DLQ after about 4 min, and nothing retries it. A measured case (2026-10-22): the operator was stopped for 240 s right after an agent's deploy; the AgentCard stayed `Synced=False (FetchFailed)`, the Controller nak'd 5 times, and the event went to the DLQ 21 s before the operator came back. The recommendation ("A-prime") keeps the Keycloak trigger and keeps the NATS message as the durable "recorded, not onboarded" record, so AIAC needs no new store. It has ten layers:
  1. **One look per fact per delivery on the NATS path.** **Partly built, the rest deferred.** Built: the `wait_for_client` flag (`orchestrator.py:265`), and the HTTP route keeps the bounded wait (`routes.py:167`). Not built: the first NATS delivery still waits for the client (`_dispatch` passes `wait_for_client=not after_not_visible`, `consumer.py:247`, which is True on the first delivery and False after a not-visible nak; the wait is `CLIENT_WAIT`, `orchestrator.py:107`), and the pod, rollout, card and MCP waits are still loops inside the handler (`nodes.py:381`, `:452`, `:560`, `:169-176`). Target design: no poll inside the handler. A fact that is not ready raises a not-ready error, and the consumer naks the message. The HTTP route (`POST /apply/service/{uuid}`, the manual repair path) keeps a bounded wait, with a flag per path like `wait_for_client`.
  2. **One not-ready class.** **Partly built, the rest deferred.** Built: the log line formats named below. Not built: the three not-ready errors are separate `HTTPException(502)` subclasses (`orchestrator.py:85`, `nodes.py:271`, `nodes.py:389`), not one base class, and `CLIENT_WAIT` and `_not_visible_seqs` (`consumer.py:195`) stay on the NATS path. Target design: the three not-ready errors already share the nak path `_NAK_ERRORS` (`src/aiac/agent/eventbus/consumer.py:108`); they get one base class. `CLIENT_WAIT` and `_not_visible_seqs` (`consumer.py:195`) leave the NATS path. The log lines keep their words and the concrete class name: `nak'd <subject> (<ErrorClass>, delivery N)` (`consumer.py:131`) and, for the dead-letter move, `moved <subject> to aiac.apply.dlq (<permanent|retryable> <ErrorClass> failure after N deliveries)` (`:261`), because the system harness filters on them (`test/system/uc1_onboard.py:915`).
  3. **Partly built, the rest deferred.** Built: the readiness facts and their order, each still polled inside the handler: the client read (`CLIENT_WAIT`, `orchestrator.py:107`, polled at `:216` when `wait` is set), `_rollout_pending` (`nodes.py:284`, called by the label poll probe at `nodes.py:358` and polled at `:381`, whose not-ready detail names a paused Deployment and a `Progressing=False` condition, `nodes.py:304-311`), the AgentCard `Synced=True` gate (probe at `nodes.py:423`, polled at `:452`), and the non-empty `tools/list` manifest (probe at `nodes.py:554`, polled at `:560`). **Deferred:** the check #6 clause at every look. Today #6 on the pods is a settle condition of the wait (`preconditions.py:97-98`), and #6 on the Deployment's pod template runs once, after the wait ends (`preconditions.py:100-109`). Target design: **The readiness facts, in order:** the client is visible in the IdP (D33); the rollout is complete (`_rollout_pending` in `src/aiac/agent/uc/onboarding/provision/nodes.py`: observedGeneration at least the generation, and the updated, total and available replicas all equal `spec.replicas`); for an agent, the AgentCard is `Synced=True`; for a tool, `tools/list` through the tool's inbound gives a manifest that is not empty. While the rollout is not complete, check #6 runs on the Deployment's pod template at every look, as it does today at the end of the wait (`preconditions.py:87`, `_await_pods`): an app `httpGet` probe never lets the rollout complete (D27), so it must fail at once as a permanent D30 error, not after the deadline. A StatefulSet or a `Sandbox` has no rollout gate (a Deployment `404` gives the pod list, `nodes.py:352-356`).
  4. **Built.** `_await_agent_skills` (`nodes.py:398`, `:445`) retries a card that is not `Synced=True`, for any reason, and no reason is a permanent failure (`_PERMANENT_ERRORS`, `consumer.py:90-97`). Intent, unchanged: **Every `Synced=False` reason stays retryable**, as decided on 2026-10-21: several reasons are transient while a workload is applied or re-created, so no reason fails fast.
  5. **Deferred.** Not built: real failures and not-ready naks both use `MAX_DELIVER` (`consumer.py:254`, `stream.py:37`), and there is no age deadline and no K count. Target design: **Separate budgets.** Not ready: give up when the age of the message (now minus `msg.metadata.timestamp`, the time the stream stored it) is above a deadline **and** the message had at least K not-ready looks; K protects a message that waited in a backlog. The not-ready count is kept in memory per stream sequence; a restart resets it (the safe side: K more looks), and the deadline still bounds it. The deadline must be longer than `AckWait` (600 s) plus one LLM run (for example 30 min), because an unacked real failure comes back only after `AckWait`, and that time counts toward the age too. Real failures (an LLM or IdP outage) no longer use `num_delivered >= 5`, because the not-ready deliveries would use up their retries (for example 6 not-ready naks, then an `LLMAccessError` at delivery 7 would go to the DLQ with no retry, after its rollback and quarantine). They are counted in memory per stream sequence, separately.
  6. **Partly built, the rest deferred.** Built: a not-ready nak is logged at INFO (`consumer.py:130`), and every failure is also logged at ERROR with its traceback (`log_by_type`, `consumer.py:252`). Not built: the nak delay is a single value, set by `AIAC_NOT_VISIBLE_NAK_DELAY_SECONDS` (default 30 s, `consumer.py:110`), not one that grows, and `max_deliver` is 5 (`stream.py:37`), and there is no age cap or WARN at the deadline. Target design: **Backoff and a backstop.** The nak delay grows (for example 10, 20, 40, then 60 s), so many pending workloads do not keep the consumer busy. The server `max_deliver` is raised strictly above `ceil(deadline / minimum delay) + K + 5`. Before any work, a message with `num_delivered > 1` whose age is above a hard cap (larger than the deadline) goes to the DLQ: this bounds a crash loop by time, because the server drops a message at `max_deliver` with no DLQ entry. A not-ready look is logged at INFO, and the deadline once at WARN.
  7. **Partly built, the rest deferred.** Built: the tool's bootstrap CR is written before Provision (`orchestrator.py:381-383`). Not built: the tool's ready-wait is a loop of up to `AIAC_MCP_DISCOVERY_READY_TIMEOUT` (180 s, `nodes.py:169-176`), `_MCP_WAIT` is a loop (`nodes.py:560`), and a failure after the bootstrap drops the CR (`orchestrator.py:415-417`). Target design: **The tool path.** The 180 s ready-wait and `_MCP_WAIT` become single looks. The bootstrap CR stays across not-ready deliveries (today every failure after the bootstrap deletes it, `orchestrator.py:415`, so a nak'd tool's OPA could never load it). The Orchestrator drops the CR when the onboarding gives up (the consumer passes "last allowed look" into `onboard_and_apply`, so the consumer stays a thin adapter); on the HTTP route a not-ready error after the bounded wait drops it too. A Controller restart deletes the CR (the D28 `PUT /policy`), so each delivery writes it again (it is idempotent).
  8. **Built.** The card is read from the AgentCard (`list_agentcards`, `provision/kube.py:69`), and `AgentRuntime.status.card` is not used. Unchanged target: **The card source stays the AgentCard.** The operator marks AgentCard deprecated in favour of `AgentRuntime.status.card` (`internal/controller/agentcard_controller.go:184-190`), but `AgentRuntime` has no "card fetched" condition and no timed retry of a failed fetch (`agentruntime_controller.go:986`, `:365`), so it would bring back the wrong-role-set bug that the `Synced=True` gate fixed.
  9. **Deferred.** Not built: the start sequence runs check #4 and the resync only (`controller/start.py:162-175`); nothing publishes `aiac.apply.service.*` at start. Target design: **A scan at start.** After the D28 resync, the Controller publishes `aiac.apply.service.{uuid}` for each enabled Keycloak client whose `client.name` is `<namespace>/<workload>` (the operator's naming, `clientregistration_controller.go:266`) and that has no stored SPM. This retries an event that went to the DLQ at the deadline, and an event that the SPI lost (D33). The SPI sends no message ID, so a duplicate of a pending message is possible; it is safe (the onboarding is idempotent and serialized per service) but costs one run. If NATS is not reachable, the scan logs a WARN and is skipped.
  10. **Deferred.** Not built: none of the waits and the single nak delay that this layer replaces is removed (`consumer.py:110`, `:195`, `:247`; `orchestrator.py:107`; `nodes.py:169-176`, `:381`, `:452`, `:560`). Target design: **What it replaces.** On the NATS path: the in-handler waits `CLIENT_WAIT` (D33 (d)), `_LABEL_WAIT` and `_CARD_WAIT`; the single 30 s nak delay and `_not_visible_seqs` (D33 (e)); "the redelivery runs the wait again in full". It changes a D33 known limit: a `404` for an unknown or deleted UUID stays "not ready" until the deadline (for example 30 min), not about 2.5 min.
  - **The options compared** (trigger · consumer block · restart · never-ready workload · tool path · RBAC · D20):
    - **A. Poll inside the handler, nak at the end (today):** `CLIENT_CREATED` · up to ≈114 s (agent) or ≈324 s (tool) per delivery · redelivery of the unacked message · DLQ after 5 deliveries, which the not-ready naks share with real failures · 180 s ready-wait, then `_MCP_WAIT` · no change · denied until onboarded, and forever after the DLQ until a manual `POST /apply/service/{uuid}`.
    - **A-prime (recommended; partly built, see the layers):** `CLIENT_CREATED` · about 1 s per look · redelivery; the in-memory counts restart (safe side) · DLQ at the time deadline with K looks, then the start scan retries it · single looks, the bootstrap CR kept · no change · denied until onboarded or the deadline.
    - **B. A Kubernetes watch in the Controller fires:** an AgentCard `Synced=True` and rollout-complete event for a client that the Keycloak event recorded · none for the wait · a re-LIST at start recovers missed events only if the "recorded" set is durable; the D28 resync starts no onboarding for a client with no SPM · no deadline, no signal · no help: a tool has no AgentCard (`internal/controller/agentcardsync_controller.go:120-125`), and no Kubernetes object reports the MCP manifest or the bundle load · `watch` on `agentcards`, `deployments`, `statefulsets` · denied until the watch fires. Merits: no deadline, faster after ready, could react to a card change. A variant that only publishes to NATS keeps the thin consumer, but still does not help tools.
    - **C. Use `AgentRuntime`:** not a trigger: `Ready=True` (reason `Configured`, `agentruntime_controller.go:341`) means "the operator wrote its config onto the template", not "rollout complete" or "card fetched"; `observedGeneration` is the `AgentRuntime`'s own (`:170`), and `configuredPods` counts old and terminating pods too (`:568-586`) · consumer block: as the option it is combined with · restart: as combined · never-ready workload: as combined · no tool signal · `list` on `agentruntimes` (the CR name can differ from the workload name) · D20: as combined. It cannot be a gate either: the event exists only after the `AgentRuntime` wrote the label, and the template changes again after it.
    - **D. Reschedule a fresh copy instead of a nak** (NATS scheduled messages, `Nats-Schedule`): trigger unchanged · as A-prime · the copy is stored, so it survives · the deadline from a first-seen header · as A-prime · none · as A-prime. The copy starts at `num_delivered = 1` and carries its counts, so the budgets separate with no Controller memory. Costs: the stream feature cannot be turned off, it needs a new stream subject, it is not verified with WorkQueue retention, and publish then ack is not atomic.
    - **E. A heartbeat (`msg.in_progress()`) and a shorter `AckWait`:** trigger unchanged · consumer block unchanged · restart unchanged · never-ready workload unchanged by itself · tool path unchanged · no RBAC change · D20 unchanged. It is not a trigger change; it shortens the retry of real failures. D33 kept `AckWait` at 600 s only because NATS would redeliver a running onboarding; the heartbeat removes that reason, so an unacked real failure comes back in about 60 s and costs much less of the not-ready deadline.
  - **Rejected:** A as it is (the consumer stays blocked for minutes per slow workload); B (a new watch path, `watch` RBAC and a durable "recorded" set, and no help for tools); C (`AgentRuntime` has no readiness or "card fetched" signal); D (not verified with WorkQueue retention, and a stream feature that cannot be turned off; it stays the alternative for the counts of layer 5). E is not rejected: it is a separate, smaller follow-up, because it changes `AckWait`, which D33 fixed.
  - **Known limits:** no positive "bundle loaded" signal for a tool, so a `tools/list` look can get `403` (D20) while the tool's OPA has not loaded the bootstrap CR, and a `403` cannot tell that from a CR that denies discovery; the AgentCard is deprecated upstream; the message age uses the broker's clock; the server drops a message at `max_deliver` silently (AIAC subscribes to no `MAX_DELIVERIES` advisory); the in-memory counts reset at a Controller restart.
  - **Specs that change if it is accepted:** this PRD (the UC-1a call flow, D33 (d) and (e), "Event Broker uses WorkQueuePolicy", "Event Broker decouples all automated triggers from the Agent" and "NATS consumer is a thin adapter" (the scan makes the Agent a publisher), §6 known limits (enforcement, and the onboarding event D33), §7.6, §8 Kubernetes manifests and `aiac-agent-config`); [components/aiac-agent.md](components/aiac-agent.md) (Ack contract, NATS Consumer Configuration, `## Configuration` with the `ONBOARD_*` and `AIAC_MCP_DISCOVERY_READY_TIMEOUT` rows, the paragraph after the table, and the missing `ONBOARD_MCP_WAIT_*` rows, Async failure classification, Exception → HTTP status, Start sequence); [components/aiac-agent/uc1-service-onboarding.md](components/aiac-agent/uc1-service-onboarding.md) (Triggers, Orchestrator, "The first read waits for a new client (D33)", Precondition checks (D30), Tool discovery and the bootstrap CR, Failure & Rollback, Nodes); [components/event-broker.md](components/event-broker.md) (Stream Configuration, Subjects, Delivery Guarantees, Consumer config at start); [components/policy-computation-engine.md](components/policy-computation-engine.md) (Bootstrap CR (tool discovery)); the system harness (`test/system/uc1_onboard.py:229-234`, the `ONBOARD_TIMEOUT` comment sized on today's nak cycle, and `docs/testing/uc1-onboarding-pipeline.md:320-329`, the gate budgets); and the harness gates of the same decision, which are test-side work with no runtime change: `final_rollout_reason`, `stack_diagnosis`, the operator log capture (`operator_change_note`, `capture_operator_logs`) and the CR content gates (`agent_cr_content_problems`, `tool_cr_content_problems`) in `test/system/uc1_onboard.py`; the pure deciders among them are pinned by `test/unit/agent/uc/onboarding/test_uc1_staged_gates.py` (`stack_diagnosis` is not pinned there). The code side: `src/aiac/agent/eventbus/consumer.py` and `stream.py`, `src/aiac/agent/uc/onboarding/orchestrator.py`, `preconditions.py` and `provision/nodes.py`, `src/aiac/agent/controller/start.py`.
  - **Open questions:** (1) the values: the deadline (30 min?), K (6?), the nak delay steps, the hard age cap and the `max_deliver` backstop; (2) the count of real failures: in memory per stream sequence, or in headers (option D)?; (3) the start scan: retry a client that failed D30 (not disabled, no SPM) at each start, or skip it? Who reads the DLQ?; (4) a tool's bundle-loaded signal: ask upstream (`bundle-service` or the OPA status plugin), or accept a `403` look as "not ready"?; (5) should `SignatureInvalid`, `SigstoreVerificationFailed` and `NoProtocol` become permanent? That would reverse layer 4; (6) upstream asks to the rossoctl operator: a "card fetched" condition and a timed retry on `AgentRuntime`, a stricter "workload ready" than `Available=True` for the AgentCard fetch (`internal/controller/agentcard_controller.go:620`), and the deletion of the Keycloak client in the `AgentRuntime` finalizer; (7) option E: part of D35, or a separate decision?; (8) after the deadline, must AIAC disable the client (a visible failed marker), or leave it enabled with no CR (denied by D20)?; (9) the alternative of waiting inside a task per message (a readiness gate that runs in parallel, with the build and the apply kept serial) instead of the nak loop.
- **`aiac.pdp.policy.library` has one caller: `aiac.policy.computation`.** AIAC Agent sub-agents do not call the PDP Policy Library directly. The Controller calls `compute_and_apply()`, `decommission()` or `rerender_role()` (D32), and the UC-1 Orchestrator calls `compute_and_apply()`, `bootstrap()`, `drop_bootstrap()` and `quarantine()`. At each start, the Controller calls `resync()`. This centralises all Policy Model Store ↔ PDP Policy Writer coordination.
- **Clean `idp` / `pdp` / `policy` Python namespace split.** IdP-related code (Keycloak entity management) lives under `aiac.idp.*`; PDP policy code (OPA Rego writing) lives under `aiac.pdp.*`; shared policy model and computation code lives under `aiac.policy.*`.
- **`aiac.policy.model` is dependency-free (only `pydantic` + `aiac.idp.configuration.models`).** `PolicyRule`, `RuleEffect`, `ServicePolicyModel`, `PolicyModel`, the shared projection `project_inbound` and `RoleHolders` (`aiac.policy.model.holders`, the current holders of each role, D32) live in a neutral namespace importable by any consumer — Policy Model Store library, PDP Policy Library, PCE, the UC-1 focal-entity resolver of the AIAC Agent — without forcing a dependency on any service namespace.
- **`PolicyRule.role` and `PolicyRule.scope` are typed objects.** They hold `Role` and `Scope` instances from `aiac.idp.configuration.models`, enabling the PCE to route each rule by `scope.serviceId` and classify it by `role.kind`, with no IdP lookup per rule. The `role.actorIds` of a rule or a stored edge is a snapshot: the PCE replaces it with the current holders before it uses it (D32).
- **PCE merge semantics are additive, with drift-GC and an authoritative offboard.** The default merge (`override=False`) is additive — new rules are appended to a service's SPM inbound rules, routed by effect into `inbound_allow_rules` / `inbound_deny_rules` (dedup by `role.id + scope.id + effect`); existing edges are preserved. Three mechanisms remove edges: (1) **reconcile drift-GC** prunes each *touched* SPM against the `get_services()` catalog on every write, dropping edges whose scope or agent-role no longer exists and collapsing churned/duplicate user-role generations (order-independent; skipped on a catalog miss so a transient outage never wipes an SPM); (2) **`decommission(service_id)`** — the authoritative service **offboard** — deletes a decommissioned service's SPM, purges its outbound footprint from other SPMs (except a role that another service in the catalog still holds: its edges stay, and the CRs that use it are rendered again without the removed service, D32 (b)), deletes its CR (agent or tool, `delete_service_cr`), and redeploys the affected services (keyed by clientId, since an offboarded client is gone from `get_services()`; also every service whose SPM has an edge that can still name the removed service, D32 (b)); and (3) **`quarantine(service_id, deleted_roles)`** — the UC-1 failure path. The Orchestrator first deletes the roles/scopes that the failed run created and disables the client. Then `quarantine` deletes the service's SPM, removes its roles from the other SPMs (except a role that another service in the catalog still holds: its edges stay, and the CRs that use it are rendered again without the removed service, D32 (b)), deletes the service's CR (agent or tool, `delete_service_cr`; under D20 the pod is then denied), and redeploys the affected services. Both removals change the store last (the CR delete and the redeploy come first, and the delete of the SPM is the last step), so a removal that fails part way is done again by its retry. Fine-grained **single-rule** revocation is still TBD; `override=True` gives role-level replace. A routing guard in `compute_and_apply` drops every rule that touches a disabled or deleted service (the `focus_service` of a re-onboarding is exempt). For a shared `Agent`-kind role, one live holder is sufficient (D32). After the store writes, the policy-model stage deploys only the affected services (D23). These are the services whose SPM the run touched (changed or not); a zero-rule focus SPM counts (D21). A run that lifts a quarantine (the re-onboarding of a disabled focus service) also deploys every live service whose SPM has an edge of a role of the focus service, so the focus service is a holder in those CRs again. Their rules did not change, so the run writes only those of these SPMs whose stored holders are stale (see [components/policy-computation-engine.md](components/policy-computation-engine.md#quarantine-failed-onboarding)). A stale or missing CR stays until the service is affected again, or until the resync. One in-process lock, `_pce_lock`, serializes `compute_and_apply`, `decommission`, `quarantine`, `rerender_role`, `bootstrap`, `drop_bootstrap` and the resync (D22). The read model `policy_model_for` takes no lock. Every rules-based Rego package defaults to DENY (`default allow := false`); there is no default-effect field. The pass-through packages are the only ALLOW packages (D25).
- **PDP services bind to `0.0.0.0`.** Exposed as Kubernetes ClusterIP Services so that the Agent Pod can reach them over the cluster network.
- **RBAC via OPA Rego rules.** AIAC manages role → service permission mappings. The PDP Policy Writer renders each entry of the policy model into two Rego request packages and writes them to that service's own `AuthorizationPolicy` CR (one per managed service). `bundle-service` composes the CRs into per-pod OPA bundles, which the OPA plugin of each agent and tool pod polls.
- **Status: not built yet** — the RAG Pod (ChromaDB, RAG Ingest Service, Policy Guardrails Agent). There is no code or manifest for it. The next five bullets describe the planned design.
- **RAG Pod is a StatefulSet with persistent ChromaDB storage.** ChromaDB data is stored on a 1 Gi `ReadWriteOnce` PersistentVolumeClaim mounted at `/chroma/chroma` (ChromaDB default). On pod recreation, the StatefulSet rebinds the same PVC and ChromaDB resumes from persisted state without re-ingestion. The pod runs a single replica.
- **RAG Pod runs ChromaDB, RAG Ingest Service, and the Policy Guardrails Agent together.** Exposed as `aiac-rag-service` on ports 8000 (ChromaDB default) and 7073 (RAG Ingest Service).
- **The Policy Guardrails Agent is not exposed on the RAG Pod's ClusterIP Service.** It is reachable only on the pod's loopback network (`localhost:7075`), making the RAG Ingest Service structurally the only caller.
- **Guardrails verification is a synchronous, per-document, pre-flight, fail-closed gate.** The RAG Ingest Service calls the Policy Guardrails Agent once per document before making any ChromaDB mutation; any rejection fails the whole request with nothing written, and an unreachable or erroring agent is treated the same as a rejection unless verification is explicitly disabled via `AIAC_GUARDRAILS_ENABLED`.
- **The Policy Guardrails Agent has no Event Broker involvement.** It neither publishes nor consumes NATS subjects; the RAG Ingest Service's existing `aiac.apply.policy.build` publish is unchanged.
- **AIAC Agent is stateless.** Changes are applied immediately on trigger — no pending session or human confirmation step.
- **Grant/prohibit conflicts surface on `/apply` as a `422` `ConflictReport`.** `/apply` is the sole policy entry point. A genuine conflict — a cross-pass structural conflict or the LLM auditor's contradiction — aborts the apply (no `compute_and_apply` call) and returns a `ConflictReport` (all conflicts at once, with verbatim quotes) as the `422` body. On UC-1 onboarding, the Orchestrator first rolls back what Provision created, disables the client, and runs the PCE `quarantine`. The earlier standalone read-only `POST /policy/check` diagnostic is **retired** — the diagnostic is folded into `/apply` ([PRB design decision: identify conflicts, never reconcile](components/aiac-agent/policy-rules-builder.md#design-decision-identify-conflicts-never-reconcile) / #2503).
- **Event Broker decouples all automated triggers from the Agent.** The Keycloak SPI listener and RAG Ingest Service publish to NATS subjects; the Agent subscribes as a durable competing consumer. This removes all direct dependencies between trigger sources and the Agent.
- **`rebuild` and `offboard` bypass the Event Broker.** They are operator-only commands issued directly via HTTP (`kubectl port-forward`). They are never published to NATS and have no NATS listener.
- **NATS consumer is a thin adapter.** It receives events from the Event Broker and calls the same internal handler functions used by the debug HTTP endpoints. No business logic lives in the consumer.
- **Agent HTTP endpoints are retained for debugging.** They are not the primary trigger path; the NATS consumer is. `kubectl port-forward` to the Agent is used only for `rebuild`, `offboard`, the two repair routes (`POST /apply/role-members/{role_id}`, D32, and `POST /apply/service/{service_id}`, D33) and debugging.
- **Event Broker uses WorkQueuePolicy.** Messages are removed from the stream after acknowledgement. Unacknowledged messages survive Agent pod restarts and are redelivered automatically. After 5 failed deliveries, messages are routed to `aiac.apply.dlq`. A permanent failure (conflict, contradiction, PRB error, unparseable LLM response, failed precondition check) goes to the DLQ on the first delivery. A not-ready error — `ServiceNotVisibleError` (the IdP does not show the new service yet, D33), `WorkloadNotReadyError` (the rollout of the workload is not complete yet) or `AgentCardNotReadyError` (the agent's AgentCard is not `Synced=True` yet) — gets a nak with a delay, so NATS redelivers it after `AIAC_NOT_VISIBLE_NAK_DELAY_SECONDS`, not after `AckWait`.
- **AIAC init container gates Agent startup.** Before the Agent container starts, the `aiac-init` init container (same image, `python -m aiac.agent.init.wait_and_provision`) waits for NATS, IdP Configuration Service, and PDP Policy Writer to be healthy (RAG Ingest Service only when `AIAC_RAG_INGEST_URL` is set). Then it creates the `aiac-events` JetStream stream idempotently.
- **All `__init__.py` files under `aiac.*` are empty.** Callers use explicit submodule paths: `from aiac.idp.configuration.models import Subject`, `from aiac.policy.model.models import PolicyModel`.
- **ChromaDB hosts two collections: `aiac-policies` and `aiac-domain-knowledge`.** Collection slug to ChromaDB name mapping: `policy` → `aiac-policies`, `domain-knowledge` → `aiac-domain-knowledge`. **Status: not built yet** — there is no ChromaDB in the deployment.
- **`user/{id}` trigger not implemented.** OPA rules are role-scoped; individual user creation/update does not require agent intervention. A change of the realm roles of a user or of an agent service account is different: it changes the holders of a role, which the CRs contain. So the SPI publishes `aiac.apply.role-members.{role-id}`, and the PCE renders the CRs that use the role again (D32).

---

## 6. Rossoctl / Keycloak / OPA Interfaces

**AIAC ↔ Rossoctl platform**
The AIAC Agent reads `AgentCard` custom resources, pod labels (`rossoctl.io/type`), and Services from the Kubernetes API to
extract service metadata during UC-1 service onboarding. For the precondition checks (D30), it also reads the rollout status of the
workload's Deployment, the pod's containers and probes and the namespace ConfigMap `authbridge-runtime-config` at each onboarding, and the `default` `AuthorizationPolicy` in the
bundle-service namespace at each start. The `aiac.idp.configuration` and `aiac.pdp.policy.library` Python packages are the integration surface for other Rossoctl components needing typed access to the IdP and PDP respectively.

**AIAC ↔ Keycloak**
The IdP Configuration Service proxies Keycloak Admin REST endpoints under generic entity names (subjects, roles, services, scopes, assignments). Read endpoints include per-service role and scope enrichment. At each onboarding, AIAC also makes sure that the client scope `aiac-username-sub` and its `username-to-sub` mapper exist, and links the scope as a default scope to the client of the onboarded service (`POST /services/{id}/subject-scope`, D31). The same call, and the startup of the IdP Configuration Service, also link the scope as a default scope to each platform login client (`PLATFORM_SOURCE_CLIENTS`, default `rossoctl`). AIAC adds no client mapper to a login client. The Keycloak SPI listener publishes entity lifecycle events to NATS after the Keycloak commit (D33); it lives in `keycloak-spi/` in this repo. It also publishes a realm role-mapping change (`aiac.apply.role-members.{role-id}`, D32), because the CRs contain the holders of each role. A realm is a tenant: AIAC applies one policy to all AIAC-managed services of the realm, and gives no isolation between namespaces in one realm (D32).

**AIAC ↔ OPA**
The PDP Policy Writer (`aiac-pdp-policy-opa`) writes one `AuthorizationPolicy` Kubernetes CR for each managed service, agent or tool. Each CR has the two Rego request packages `authbridge.client.inbound.request` and `authbridge.client.outbound.request`, rendered from the service's entry in the policy model. Each agent and tool pod embeds two OPA plugin instances inside AuthBridge (one for the inbound pipeline, one for the outbound pipeline); `bundle-service` composes the CRs into per-pod OPA bundles, which each plugin polls. A pod's bundle has the global CRs, the `scope: namespace` CRs of its namespace, and its client CR: the CR whose namespace and name are the namespace and the ServiceAccount of the pod's SPIFFE ID. A tool pod gets the AuthBridge sidecar only when the operator's `injectTools` is on. AuthBridge requires no changes when policy rules are updated. Full spec: [components/pdp-policy-writer-opa.md](components/pdp-policy-writer-opa.md).

The tool's own inbound OPA checks each MCP tool call (D26), and an agent's inbound checks its callers at agent level (D26a). The outbound of every service is a pass-through (D24). In an AIAC setup, the global combiner denies a pod that has no client CR (D20).

**Known limits (enforcement)**
- The agent inbound is agent-level (D26a). The OPA input has no skill ID.
- A request without identity does not pass a rules-based inbound (D27). So callees must use `tcpSocket` or `exec` probes, and the proxy denies the A2A agent card and `/metrics`.
- In reverse-proxy mode (the default), other pods can reach the moved app port directly, with no JWT and no OPA (D30 #3). Use transparent mode or a NetworkPolicy for the app port.
- The AgentCard sync: when no `<agent>-card-signed` ConfigMap exists, the operator fetches the agent card over HTTP with no token from the first Service port (only the optional `agentcard-signer` init container writes that ConfigMap). The demo reaches the moved app port directly (the D30 #3 hole). If that path is closed, D20 and D27 deny the fetch, and the agent onboarding fails (the card does not sync, so Provision gets no skills). Then use the signed-card ConfigMap.
- The outbound pass-through has no egress check.
- The changed combiner is global (D20): one `scope: global` CR in the bundle-service namespace. In every namespace whose pipeline has `opa`, it denies on both request legs each sidecar pod that has no client CR (a `scope: namespace` CR with `override` still allows). This includes a service that is not onboarded yet, a quarantined or decommissioned service, and a workload that AIAC does not manage.
- A quarantined tool cannot be lifted until offboarding through Keycloak is built ([C5](components/aiac-agent/uc1-service-onboarding.md#failure--rollback)). A failed D30 check does not quarantine and does not disable the client, so it does not cause this limit.
- `DELETE /policy` has no AIAC caller. Under D20 it denies every managed pod ([C1](components/pdp-policy-writer-opa.md#known-limits)).
- A client that is disabled by hand keeps its SPM and CR, and gets no new rules, until the next resync quarantines it ([C2](components/policy-computation-engine.md#routing-guard-disabled-services)).
- A CR change takes effect at the next poll of the OPA plugin (10 s minimum, up to 120 s). Before the first bundle loads, every request gets `503`.
- Pods that share a ServiceAccount share one CR and one bundle.

**Known limits (the subject, D31)**
- The `sub` override with a username is not a use that Keycloak documents. It goes against OIDC Core §5.7 and RFC 9068 §2.2, which make `sub` the stable identifier of the user. The username precondition (§8) gives the same stability. Keycloak still finds the user, because it reads the user from the session of the token (`sid`), not from `sub`. For a token with no `sid`, Keycloak reads `sub` as the user ID, then `preferred_username` (Keycloak 26.5.2, see [the analysis §1.5](../analysis/user-subject-across-token-exchange.md#15-keycloak-facts-2652)). So such a token needs the `preferred_username` claim, or Keycloak does not find the user.
- A backchannel logout token keeps `sub` = the user ID. AIAC-managed services are resource servers behind AuthBridge, so they are not expected to get logout tokens (**to verify**).
- A token of the service account of a client (client credentials, for example the UC-1 discovery token) gets `sub` = `service-account-<clientId>`. This causes no problem: the self-discovery rule of a tool keys on `client_id`, not on the subject (D26).
- The legacy token exchange (V1) is on in the realm. Keycloak sends a request to V1 only when the standard exchange (V2) declines it: the requester client has no `standard.token.exchange.enabled`, or the request has `requested_subject`, `requested_issuer` or `subject_issuer`. The AuthBridge requests do not meet these conditions (the operator sets the switch on each workload client, and AuthBridge sends none of these parameters), so V2 handles them. If V1 handles a request, it builds the token from the scopes of the target client, not of the requester. AIAC links `aiac-username-sub` to each managed agent and tool, so an exchange to an onboarded service still gets `sub` = the username. A target that AIAC has not onboarded gives the user ID, but it has no CR, so the global combiner denies it (D20). A wrong subject can only cause a deny: the CRs key users by username, a user ID matches no key, and each rules-based package denies by default (D25). AIAC does not depend on a V1 setting (§8).
- A service that was onboarded before D31 gets the link at its next onboarding. The Controller start does not add the link (no backfill), and a pod restart does not start an onboarding (the SPI publishes only on a client create). The start of the IdP Configuration Service links the scope only to the login clients. If an admin deletes the scope, Keycloak removes its link from every client. The next onboarding links it again only to the client that it onboards and to the login clients. To link the scope again, start the onboarding of each managed service again (`POST /apply/service/{uuid}` on the Controller), or call `POST /services/{uuid}/subject-scope` on the IdP Configuration Service for each client that has `client.type`. After a late link, AuthBridge's `token-exchange-aiac` plugin can still use a token that it exchanged before the link (`sub` = the user ID): it caches each exchanged token by the subject token and the audience, until 30 s before that token expires. So the fix takes effect for a user at the latest when the access token lifetime ends, or at once after a restart of the agent pod.
- The mapping follows the **requester**, not the target. The scope is a default scope of the managed agent's client, so **every** token that the agent exchanges gets `sub` = the username, for every audience that it exchanges for, also for a target that AIAC does not manage. AIAC sets the `deny` no-token policy, so a request with no bearer to a target is refused (401) and the agent's own token is never exchanged in its place. A target outside AIAC that keys users by the Keycloak user ID sees usernames. The alternative placement (the mapper on each target's optional audience scope) applies only when the exchange request names that scope, and `token-exchange-aiac` sends no `scope`, so it is not used.
- AIAC writes to the platform login clients (`PLATFORM_SOURCE_CLIENTS`, default `rossoctl`; the rossoctl chart owns `rossoctl`): it links `aiac-username-sub` to each of them as a default scope. This is by design (decided): the login token must have `sub` = the username. AIAC adds no mapper to a login client and never makes the scope a realm default. A link that is missing comes back at the next onboarding or at a restart of the IdP Configuration Service. Option C (`subject_claim` in AuthBridge) is still the end state: it removes the scope, also from the login clients.
- Fresh installs only. AIAC does not remove a `sub` client mapper that an older runbook step added to `rossoctl` (`username-to-sub`), and there is no migration. Such a mapper gives the same `sub`, but it is a second source, and rung 2 (`test_subject_scope_linked`) fails while it is there. Remove it by hand.

**Known limits (the onboarding event, D33)**
- An onboarding for a UUID that is not in the IdP blocks the other onboardings for the whole wait (≈30 s with the defaults: `ONBOARD_CLIENT_WAIT_ATTEMPTS` × `ONBOARD_CLIENT_WAIT_BACKOFF`). A `404` cannot tell a client that Keycloak has not committed yet from one that does not exist (an unknown or deleted UUID, a phantom event, a wrong realm). The wait runs inside the lock of that UUID, and the NATS consumer handles one message at a time, so every message after it waits too. A manual `POST /apply/service/{uuid}` with a bad UUID blocks only its own request and the lock of that UUID. To make the stall shorter, set a smaller budget in `aiac-agent-config` (the SPI publishes after the commit, so the wait is defense in depth only).

**Known limits (shared roles and scopes, D32)**
- AIAC gives no isolation between namespaces in one realm. A role or a scope with the same name is shared across namespaces. To isolate tenants, use separate realms, with one AIAC-managed realm for each Keycloak server and each NATS (LIM-01). One AIAC stack serves one realm (`KEYCLOAK_REALM`). The SPI subjects have no realm in them, and the SPI sends the events of every realm that has the listener to the one NATS URL of the Keycloak server, with no realm filter. So two AIAC-managed realms on one Keycloak server mix their events, and two AIAC stacks on one NATS compete for the messages of the one durable consumer.
- A role that a user or an agent holds only through a group or through a composite parent role is not a holder. The PCE reads only the direct members of a role (`GET /roles`) and the direct roles of each service. A user role that has no `aiac.managed` marker has no holders (`GET /roles` gives it no `actorIds`). A child of a composite role that a service holds directly is an agent role: the UC-1 resolver (for each candidate role, and for each child of a composite own role in the role-focal pass) and the PCE (at each render) take the kind from the catalog, not from the `GET /roles/{name}/composites` copy, which has no kind and no members. So an edge whose role is such a child renders that service as a caller. A child that no service and no subject holds directly keeps the composites copy, as a `User` role. A decommission of the only service holder of such a child renders those CRs again, with no holder.
- The role-mapping event is at most once (core NATS, D33). If it is lost, the CRs keep the old holders until the next Controller start (the resync, D28) or a manual `POST /apply/role-members/{role_id}` on the Controller. Until then, a user who lost the role keeps access, and a user who got the role is denied.
- A user delete removes the role mappings of the user with no `REALM_ROLE_MAPPING` event (the SPI drops the `USER` admin event). The CRs keep that holder until the next render: a role-members event of the same role, a run that touches the SPM (see the snapshot limit below), the resync (D28) or `POST /apply/role-members/{role_id}`. Do not create a deleted username again (§8, D31). A client delete has the same effect on the roles of its service account, unless the operator offboards the service: `decommission` renders those CRs again at once (D32 (b)).
- The SPI drops the group membership events (`GROUP_MEMBERSHIP`), the role mappings of a group (`groups/...`) and the client-role mappings (`CLIENT_ROLE_MAPPING`). The PCE does not count a holder that comes through these paths (see the limit above), so the resync does not add it either.
- The stale-holders check of a run compares the current holders with the stored snapshot (the `actorIds` of the stored edges), not with the CR. It decides only the store write: a run deploys every SPM that it touches, so a run that touches an SPM repairs a CR that a render with no SPM write (`rerender_role`, the resync, and the redeploy of the shared SPMs of a quarantine or a decommission) left with other holders. Known limit: an SPM that no run touches keeps such a CR until a role-members event of the role or the resync ([components/policy-computation-engine.md → Role holders at render time](components/policy-computation-engine.md#role-holders-at-render-time-d32)).
- A decommission is not lifted. A new client with the clientId of a decommissioned service is an enabled service, so its onboarding does not deploy the shared SPMs of the decommission again. Their snapshot can still name that clientId, so the stale-holders check does not find them. Their CRs get the new holder at a role-members event of the role (the Provision role mapping of the new client gives one), at a run that touches the SPM, at the redeploy of the removal of another holder of the role, or at the resync (LIM-08, fail closed until then).
- A failed re-enable after a lift. The re-enable runs under the PCE lock, after the deploy (the `on_applied` of `compute_and_apply`), so no render comes between the lift and the re-enable. If the re-enable fails, the run fails, the client stays disabled, and the service is not live from then on. The CRs that the lift gave it keep it until their next render, a redelivery of the onboarding, or the resync (which quarantines a disabled service) ([components/policy-computation-engine.md → Quarantine (failed onboarding)](components/policy-computation-engine.md#quarantine-failed-onboarding)).
- Decommission cost: each decommission redeploys every live SPM that has an edge that can still name the removed service (one `list_service_policies` call, no further SPM read, one `apply_policy` call), also when the removed service held no shared role. The PCE cannot narrow this: the IdP has no record of the roles of a deleted client. A narrower scan needs the offboard (UC4) to read the roles of the client before the client delete.
- A removal that fails part way: until its retry, the store keeps `SPM(X)` and the edges that the purge removed in memory only. A render of such an edge in that time gives `X` no place in the CR (`X` is disabled or absent, so it is not a holder): fail closed. A decommission that nobody retries keeps `SPM(X)`: the resync does not remove it (`X` is not live, so the `PUT` deletes its CR only).
- The focus service can own a copy of a shared scope and hold a role that no other service holds. Then the role-focal pass of that role decides the copies of the other owners, but no pass decides the copy of the focus service: the role is not a candidate of its scope-focal pass (D32 (h)). When an admin later gives the role to a second holder, the new holder can call the copies of the other owners but not the copy of the focus service, so one shared scope has two different decisions (AC-03, fail closed). The reason: each copy keeps its own rules. Also, when the role is shared, one onboarding decides the copies in two independent PRB calls (the scope-focal pass of the focus's own copy and the role-focal pass for the copies of the other owners), and the two calls can give different decisions (see [components/aiac-agent/uc1-service-onboarding.md → Shared roles and scopes: self-mapping (D32)](components/aiac-agent/uc1-service-onboarding.md#shared-roles-and-scopes-self-mapping-d32)).
- A shared role or scope keeps the description of its first owner. A later owner with a different description gets a warning in the log, and Keycloak does not change. The PRB reads only the first description.

**AIAC ↔ Event Broker (NATS JetStream)**
The Agent subscribes to the event stream as a durable consumer with at-least-once delivery.
Unacknowledged messages survive pod restarts; failed messages are routed to a dead-letter subject.
See Section 7.6 (Event Broker) and Section 8 (Deployment) for subject names and handler mapping.

---

## 7. AIAC System Components

### 7.1 IdP Configuration Service

FastAPI service (`0.0.0.0:7071`) co-located with the PDP Policy Writer in the **Rossoctl Interface Pod**. Manages IdP (Keycloak) entity data (subjects, roles, services, scopes) via Keycloak Admin REST API. Exposes read and write endpoints for configuration entities. Stateless. All endpoints except `/health` require a `?realm=<realm>` query parameter; returns `422` if absent. `/health` requires no realm parameter — it uses `KEYCLOAK_ADMIN_REALM` directly. `KeycloakAdmin` instances are created lazily per realm and cached in a thread-safe map; the admin always authenticates via the realm in `KEYCLOAK_ADMIN_REALM`.

**Full spec:** [components/idp-configuration-service.md](components/idp-configuration-service.md)

---

### 7.2 PDP Policy Writer

FastAPI service (`0.0.0.0:7072`, `aiac-pdp-policy-opa`) co-located with the IdP Configuration Service in the **Rossoctl Interface Pod**. Renders the two Rego request packages from the policy model and writes them to one `AuthorizationPolicy` Kubernetes CR per managed service, agent or tool (D20). It renders each callee's CR from the callee's stored SPM and does no join. `POST /policy` upserts, `PUT /policy` replaces (it also deletes every other CR that has the managed-by label), and `DELETE /policy/services/{service_id:path}` deletes the CR of one service (D18c). `bundle-service` composes the CRs into per-pod OPA bundles, which each AuthBridge OPA plugin instance polls.

**Full spec:** [components/pdp-policy-writer-opa.md](components/pdp-policy-writer-opa.md)

---

### 7.3 Policy Model Store

FastAPI service (`0.0.0.0:7074`, `aiac-policy-model-store-service`) deployed as a dedicated single-replica StatefulSet (`aiac-policy-model-store`) with a `volumeClaimTemplate` PVC (1 Gi, `ReadWriteOnce`) mounted at `/data`. Owns an in-memory `ServicePolicyModel` cache (one SPM per `service_id`) backed by a SQLite database (`/data/policy_model.db`, table `service_policies`) as the authoritative structured policy store. All GET requests are served from the in-memory cache; mutations write through to SQLite synchronously; on pod restart the cache is repopulated from SQLite. The Policy Computation Engine reads current SPM state for additive merging and writes updated state after each computation. `GET /policy/services` with no `role` returns every SPM; the library call is `list_service_policies()`, and the PCE resync uses it ([C3](components/policy-model-store.md#policy-model-store-service)). The PDP Policy Writer has no dependency on the Policy Model Store; the SQLite store and the `AuthorizationPolicy` CRs are written by distinct services and serve distinct purposes.

**Full spec:** [components/policy-model-store.md](components/policy-model-store.md)

---

### 7.4 Policy Computation Engine

Pure Python library module (`aiac.policy.computation`). No FastAPI, no Kubernetes deployment, no container image. Runs in-process within the AIAC Agent pod. The AIAC Agent Controller (UC1: the Orchestrator's `onboard_and_apply`) calls `compute_and_apply(rules, override=False, focus_service=None, on_applied=None) -> None`. It folds partial policy rule lists into the per-service `ServicePolicyModel`s. Then it builds the policy model for the affected services (D23) and pushes it to OPA. More entry points: `decommission(service_id)` (offboard), `quarantine(service_id, deleted_roles)` (UC-1 failure path), `resync()` (at each Controller start, D28), `bootstrap(service_id, service_type)` (the CR of a tool before its Provision, so that UC-1 discovery passes D20), `rerender_role(role_id)` (a role-mapping event, D32) and `policy_model_for(service_id)` (read-only, D18). Under UC1, `on_applied` is the re-enable of the client; the PCE calls it under its lock, after a successful run (D32 (b)).

The PCE is the **single point of coordination** between the Policy Model Store and PDP Policy Writer: it reads the current SPMs, additively merges new rules, and writes the changed SPMs back to the Policy Model Store. Then it builds the policy model and pushes it to `aiac.pdp.policy.library.apply_policy()`. The model holds the SPMs that the run touched, changed or not (and, when the run lifts a quarantine, the SPMs that have an edge of a role of the focus service, D32 (b)). `decommission` and `quarantine` call `delete_service_cr` for agents and for tools (D20). `drop_bootstrap` calls it for a tool that has no stored SPM. `resync` calls `replace_policy` with the full policy model, then quarantines each disabled service that still has an SPM (D28). `bootstrap` calls `apply_policy` with the entry of one tool and stores no SPM.

**The role holders come from the IdP at render time (D32).** The `role.actorIds` in a stored edge is a snapshot, not the authority. At each operation (under the PCE lock for each operation that writes; `policy_model_for` takes no lock), the PCE reads `get_services()` and `get_roles()` one time and builds `RoleHolders` (`aiac.policy.model.holders`). It applies the holders to each SPM that it reads from the store and to each input rule, before the routing guard. So the routing guard, the affected set and the writer's `project_inbound` see the current holders. The holders of an `Agent`-kind role are the live services whose roles contain the role. The holders of a `User`-kind role are the direct members that `GET /roles` gives now. The catalog decides the kind: a role that a service in the catalog holds is an agent role. This relaxes the old read rule (only `get_services()`): a membership change changes who holds a role, not the policy, so it needs only a new render, and the render needs the current members. The PCE never reads `get_subjects()`. `rerender_role(role_id)` is the entry point for a role-mapping event: it holds the lock, makes no PRB call and writes no SPM. It calls `apply_policy` with the live SPMs that `get_service_policies_by_role` gives (no call when there is none). The resync, `compute_and_apply`, `quarantine`, `decommission`, `bootstrap` and the read model `policy_model_for` also render with the current holders. So `policy_model_for` now reads the IdP too, because the read model must show what the PCE deploys (D18).

All exceptions from any dependency (IdP, Policy Model Store, PDP) are logged and **re-raised** so the caller (the Controller / HTTP layer) surfaces the failure — e.g. as a 500 — instead of returning success while silently applying nothing.

**Full spec:** [components/policy-computation-engine.md](components/policy-computation-engine.md)

---

### 7.5 Library

Python package at `src/`. Clean `idp` / `pdp` / `policy` namespace split:

**IdP library** (Keycloak entity management):
- **`aiac.idp.configuration.models`** — dependency-free Pydantic models for IdP entities (`Subject`, `Role`, `Service`, `Scope`). Plain pydantic models with default field-based equality; not hashable and not used as dict keys.
- **`aiac.idp.configuration.api`** — HTTP client class `Configuration` wrapping the IdP Configuration Service; read and write access to configuration entities; returns typed Pydantic instances. It is built per realm with `Configuration.for_realm(realm)` or `Configuration.for_default_realm()` (reads `KEYCLOAK_REALM`); the methods take no `realm` argument. The PCE uses only `get_services()` and `get_roles()` (the current role holders, D32). `create_service_role` / `create_service_scope` reuse an object of the same name, also when the create answers `409` (REJ-02), and return `(object, created)`; `created` is `False` for each reuse. They log a warning when the description of a reused object is not the same (D32).

**Policy model** (shared, dependency-light):
- **`aiac.policy.model`** — canonical Pydantic models for policy entities (`PolicyRule`, `RuleEffect`, `ServicePolicyModel` and the policy model `PolicyModel`) with typed `Role`/`Scope`/`Service` fields, the shared inbound projection `project_inbound` (D18b), and `RoleHolders` (`aiac.policy.model.holders`, the current holders of each role, D32). Importable by any consumer without pulling in HTTP or service dependencies.

**Policy libraries** (OPA + Policy Model Store access):
- **`aiac.pdp.policy.library`** — HTTP client wrapping the PDP Policy Writer (OPA). Four module-level functions (D18c): `apply_policy(model)` (`POST /policy`), `replace_policy(model)` (`PUT /policy`), `delete_service_cr(service_id)` (`DELETE /policy/services/{service_id}`), `delete_policy()` (`DELETE /policy`). Each request has a timeout (`AIAC_PDP_HTTP_TIMEOUT`, default 60 s). Called exclusively by `aiac.policy.computation`.
- **`aiac.policy.model_store.library`** — HTTP client wrapping the Policy Model Store. Eight module-level functions: `get_service_policy`, `find_service_policy` (the stored SPM, or `None` on 404), `get_service_policy_by_scope`, `get_service_policies_by_role`, `list_service_policies` (every SPM; [C3](components/policy-model-store.md#policy-model-store-service)), `apply_service_policy`, `delete_service_policy`, `clear_service_policies`. `get_service_policy` returns `ServicePolicyModel` directly (a fresh empty SPM on 404). Called by `aiac.policy.computation`, and read-only (`get_service_policy`) by the UC-1 Service Policy Builder's cross-service conflict check.

**Computation library** (policy rule processing):
- **`aiac.policy.computation`** — library module implementing `compute_and_apply(rules, override=False, focus_service=None, on_applied=None) -> None`, `decommission(service_id)`, `quarantine(service_id, deleted_roles)`, `resync()`, `bootstrap(service_id, service_type)`, `drop_bootstrap(service_id)`, `rerender_role(role_id)` and `policy_model_for(service_id)`. Orchestrates IdP resolution, Policy Model Store merge, and PDP Policy Writer push.

**Full specs:** [components/library-idp.md](components/library-idp.md) · [components/library-pdp-policy.md](components/library-pdp-policy.md) · [components/library-policy-model-store.md](components/library-policy-model-store.md) · [components/policy-model.md](components/policy-model.md) · [components/policy-computation-engine.md](components/policy-computation-engine.md)

---

### 7.6 Event Broker

NATS JetStream pod (`aiac-event-broker-service:4222`). Decouples event producers (Keycloak SPI listener, RAG Ingest Service) from the AIAC Agent. Provides at-least-once delivery, replay on pod restart via `WorkQueuePolicy`, and a dead-letter subject (`aiac.apply.dlq`) after 5 failed deliveries (a permanent failure goes there on the first delivery). No authentication — ClusterIP network isolation is the access control mechanism. Stream: `aiac-events`, subjects `aiac.apply.>`, consumer group `aiac-agent-consumer`.

The at-least-once delivery starts at the stream. The Keycloak SPI listener publishes with core NATS, at most once, and only after the Keycloak commit (D33, §7.11). When the IdP does not show a new service yet (`ServiceNotVisibleError`, D33), the rollout of a new workload is not complete yet (`WorkloadNotReadyError`), or the AgentCard of a new agent is not `Synced=True` yet (`AgentCardNotReadyError`), the Agent consumer naks the message with a delay (`AIAC_NOT_VISIBLE_NAK_DELAY_SECONDS`, default 30 s). NATS then redelivers it after the delay, not after `AckWait` (600 s). Each nak uses one of the 5 deliveries. See [components/event-broker.md → Delivery Guarantees](components/event-broker.md#delivery-guarantees).

The subject `aiac.apply.role-members.{role-id}` (D32) carries a realm role-mapping change, with the payload `{"id": "<role-id>"}`. The role id is a UUID, so it needs no encoding, and the event of a deleted role can still cause a new render. The consumer calls the PCE `rerender_role(role_id)`, with no PRB run. `CONSUMER_FILTER_SUBJECTS` has `aiac.apply.role-members.*`. A nats-py `subscribe()` binds to an existing durable consumer and keeps its old config. So before it subscribes, the consumer start updates an existing durable consumer to the config of the code (`ensure_consumer`; it calls `add_consumer` only when the filter subjects, the ack policy, `max_deliver` or `ack_wait` are different). `subscribe()` creates a missing consumer. Thus a new filter subject also gets to a running cluster. The live Keycloak publishes this subject since 2026-10-08 (see the status note under [Role members · a new render](#role-members--a-new-render-aiacapplyrole-membersrole-id)).

**Full spec:** [components/event-broker.md](components/event-broker.md)

---

### 7.7 AIAC Agent

FastAPI + LangGraph service (`0.0.0.0:7070`). Receives automated triggers via the **Event Broker** (NATS JetStream durable consumer, `aiac-agent-consumer` queue group) and the operator-only `rebuild` and `offboard` commands directly via HTTP. Each NATS trigger also has an HTTP route (`/apply/service/{service_id}`, `/apply/policy/build`, `/apply/role/{role_id}`, `/apply/role-members/{role_id}`) for debugging and manual recovery; `rebuild` and `offboard` are HTTP only. Structured as a thin **Controller** (`controller/routes.py`) that dispatches `/apply/*` to the **Service Onboarding Orchestrator** (which owns compiled `StateGraph` sub-agents) or directly to the Policy Update, Role Update, and Service Offboarding handlers. A **NATS consumer** (asyncio background task in the FastAPI `lifespan` handler) is a thin adapter that receives NATS events and calls the same internal handler functions used by the HTTP endpoints:

| Use case | Trigger(s) | Sub-agents |
|---|---|---|
| Service Onboarding (Orchestrator) | `aiac.apply.service.{id}`, `POST /apply/service/{service_id}` (HTTP) | Service Provision → Service Policy Builder (sequential) |
| Policy Update | `aiac.apply.policy.build`, `POST /apply/policy/build` (HTTP), `/apply/policy/rebuild` (HTTP only) | Build sub-agent or Rebuild sub-agent (alternative) |
| Role Update | `aiac.apply.role.{name}`, `POST /apply/role/{role_id}` (HTTP) | Role sub-agent |
| Service Offboarding | `POST /apply/offboard/{service_id}` (HTTP only) | Offboard handler → PCE `decommission` (no rules) |
| Role members (a new render, D32) | `aiac.apply.role-members.{role-id}`, `POST /apply/role-members/{role_id}` (HTTP) | None: the Controller calls the PCE `rerender_role` (no rules, no PRB run) |

All sub-agent `StateGraph` instances are logically separated modules running within a single pod and process. Sub-UC agents produce `list[PolicyRule]` and return it to the Controller, which calls `compute_and_apply(rules, override)` once (UC1 excepted). They do not call `aiac.pdp.policy.library` directly. The Service Policy Builder reads `aiac.policy.model_store.library.get_service_policy` (read-only) for the cross-service conflict check. The **Policy Update** sub-agents compute a minimal rule delta between the current ChromaDB policy and the current policy state in the Policy Model Store. The **Rebuild** variant additionally clears the Policy Model Store before recomputing, and ends with `PUT /policy` through the PCE; it does not clear the OPA policy first (D28a). The **Role Update** sub-agent computes rules for all services affected by the role change. The **Service Onboarding** orchestrator classifies the new service via the pod's `rossoctl.io/type` label (for agents reads the `AgentCard` CR; for tools calls `tools/list` on the MCP endpoint of the K8s Service that has the workload's name: a GET by name, the Service must have the `protocol.rossoctl.io/mcp` label, and the endpoint is `http://{workload}.{namespace}.svc.cluster.local:{first port}/mcp`), then computes rules, then `onboard_and_apply` calls `compute_and_apply(rules, override=False, focus_service=client_id)`. Before Provision and the PRB, the Orchestrator runs the precondition checks (D30). Then, for an enabled tool only, it calls the PCE `bootstrap`, which writes the tool's CR, so that discovery passes D20. A disabled (quarantined) tool gets no bootstrap ([C5](components/aiac-agent/uc1-service-onboarding.md#failure--rollback)). On a build failure the Orchestrator rolls back, disables the client, and calls the PCE `quarantine`. A failed check changes nothing (no rollback, no quarantine). Stateless; changes are applied immediately. Integrated retry with differentiated error codes per upstream.

**Status: not built yet** — the Policy Update (Build, Rebuild) and Role Update sub-agents are stubs that return no rules. Rebuild clears nothing. The Agent reads the policy from `AIAC_POLICY_FILE`, not from ChromaDB.

A genuine grant/prohibit conflict on `/apply` returns a `422` `ConflictReport` — see §5 Key architectural decisions.

A failed precondition check returns `409` with the body `{"detail": "…", "failed_checks": [...]}`. The NATS consumer treats it as permanent and sends it to the DLQ at the first delivery (D30). It is not a rollback error, so there is no rollback and no quarantine.

**Start sequence** (FastAPI `lifespan`): (1) run start check #4 on the global combiner; (2) run the PCE resync (D28); (3) start the NATS consumer. A failure in step 1 or 2 stops the Controller. The pod then restarts, and the sequence runs again. `GET /health` answers only after the start sequence ends, so the Deployment has a `startupProbe` (`httpGet /health`) whose budget covers the start sequence.

**Read-only route** `GET /policy/services/{service_id:path}` (D18): it returns `200` with the policy model that holds only the entry of that service, or `404` if the service has no SPM. It is for tests and debugging.

**Full spec:** [components/aiac-agent.md](components/aiac-agent.md)

---

### 7.8 RAG Knowledge Base

ChromaDB vector store (`aiac-rag-service:8000`) hosting two collections: `aiac-policies` (access control policy rules) and `aiac-domain-knowledge` (org/business context such as team rosters, application ownership, and department mappings). Both collections are managed by the RAG Ingest Service and read by the AIAC Agent. Co-located with the RAG Ingest Service in the RAG Pod. ChromaDB data is persisted on a 1 Gi PVC mounted at `/chroma/chroma`; the RAG Pod is a StatefulSet.

**Status: not built yet** — no ChromaDB code or manifest; the Agent reads the policy from `AIAC_POLICY_FILE`.

**Full spec:** [components/rag-knowledge-base.md](components/rag-knowledge-base.md)

---

### 7.9 RAG Ingest Service

FastAPI service (`0.0.0.0:7073`) co-located with ChromaDB. Thirteen collection-parameterized endpoints across three semantics: complete collection replacement (`POST /ingest/{collection}/{text|file|url}`), document-level upsert (`POST /ingest/{collection}/update/{text|file|url}`), and explicit removal (`DELETE /ingest/{collection}/{doc_id}`). The `{collection}` slug is validated against `AIAC_RAG_COLLECTIONS` (default: `policy,domain-knowledge`). After every successful ingest the service publishes to `aiac.apply.policy.build` on the Event Broker (`NATS_URL`). Developer access via `kubectl port-forward`.

**Status: not built yet** — no RAG Ingest Service code or manifest.

**Full spec:** [components/rag-ingest-service.md](components/rag-ingest-service.md)

---

### 7.10 Policy Guardrails Agent

FastAPI service (`0.0.0.0:7075`) co-located with ChromaDB and the RAG Ingest Service in the **RAG Pod**. Verifies each document before the RAG Ingest Service writes it to ChromaDB — one verification call per document, pre-flight (before any ChromaDB mutation), all-or-nothing (any rejection fails the whole ingest request, nothing is written), fail-closed (an unreachable or erroring agent is treated as a rejection unless verification is disabled via `AIAC_GUARDRAILS_ENABLED`). Reachable only on the RAG Pod's loopback network — not exposed on `aiac-rag-service`, so the RAG Ingest Service is structurally the only caller. May read ChromaDB for evaluation context. Neither publishes nor consumes Event Broker subjects. One service exposing two independently-developed API families (`policy`, `domain-knowledge`) selected by collection slug. The `policy` family is defined — LangGraph agent running **policy hygiene** (on-topic/well-formed, actionable/translatable, internally consistent) and **contradiction against the persistent corpus** (`update` only; `replace` gets hygiene only), returning a two-level-severity verdict; the `domain-knowledge` family is specced independently later.

**Status: not built yet** — no Policy Guardrails Agent code or manifest.

**Full spec:** [components/policy-guardrails-agent.md](components/policy-guardrails-agent.md)

---

### 7.11 Keycloak SPI Listener

A custom Keycloak Event Listener SPI (Java) that listens to Keycloak's internal event bus and translates entity-scoped events into NATS publish calls to the Event Broker. The AIAC Agent subject schema is authoritative; the SPI README references it.

| Keycloak Event | Event Broker subject |
|---|---|
| All user events (for example `REGISTER`, `UPDATE_PROFILE`) and all other admin events, also the group membership (`GROUP_MEMBERSHIP`), the role mappings of a group (`groups/...`) and the client-role mappings (`CLIENT_ROLE_MAPPING`) | — (dropped; a user create or update does not change who holds a role, and AIAC does not count a role that comes through a group or a client-role mapping, D32. A user delete removes the role mappings of the user with no `REALM_ROLE_MAPPING` event, so the CRs keep that holder until the next render: see §6, Known limits (shared roles and scopes, D32)) |
| `CLIENT_CREATED` (admin event `CLIENT` + `CREATE`) | `aiac.apply.service.{id}` (the internal client UUID) |
| Role created/updated (admin event `REALM_ROLE` or `CLIENT_ROLE` + `CREATE` or `UPDATE`) | `aiac.apply.role.{name}` (percent-encoded) |
| A realm role assigned or unassigned (admin event `REALM_ROLE_MAPPING` + `CREATE` or `DELETE`, resource path `users/{user-id}/role-mappings/realm`; users and agent service accounts) | `aiac.apply.role-members.{role-id}`, one for each role in the event representation (D32) |

**Publish after the commit (D33).** Keycloak calls the listener inside the admin request, before it commits the change. So `onEvent` does not publish: it maps the event and queues the subject. One after-completion transaction for each listener-provider instance (Keycloak creates one for each `AdminEventBuilder`, in practice one for each admin request) publishes the queued subjects after the commit. A rolled-back admin change (a rollback, or a failed commit) publishes nothing. With no active transaction, the listener publishes at once. The publish is core NATS, at most once, with no outbox. A failed publish is logged and dropped; it does not fail the admin request. See [keycloak-spi/README.md → Publish after the commit](../../keycloak-spi/README.md#publish-after-the-commit).

**The role-mapping event (D32).** The listener reads the role ids from the event representation, a JSON array of `RoleRepresentation` (each with `id` and `name`). Keycloak sets the representation on each role-mapping event, also when the realm has `adminEventsDetailsEnabled = false` (verified in the Keycloak 26.5.2 bytecode). The payload is `{"id": "<role-id>"}`. A missing or bad representation is logged and dropped; the resync repairs it. The event uses the same publish after the commit as the other events. Keycloak sends the event also for a mapping that is already there (`addRealmRoleMappings` sends it for each request that is not empty, and the grant of a role that the user has is a no-op), so a Provision re-map gives the event too. The live platform Keycloak runs the listener since 2026-10-08 (see the status note under [Role members · a new render](#role-members--a-new-render-aiacapplyrole-membersrole-id)).

**Full spec:** [keycloak-spi/README.md](../../keycloak-spi/README.md).

---

## 8. Deployment

### Kubernetes manifests

Five manifest files (`rag-statefulset.yaml` is not built yet):

| File | Contents |
|------|----------|
| `k8s/pdp-interface-deployment.yaml` | `aiac-pdp-config` ConfigMap + Rossoctl Interface Pod Deployment (IdP Configuration Service container + PDP Policy Writer container) + two ClusterIP Services (`aiac-pdp-config-service:7071`, `aiac-pdp-policy-service:7072`) + `aiac-pdp-policy-writer` ServiceAccount, ClusterRole and ClusterRoleBinding (`get`, `list`, `create`, `update`, `patch`, `delete` on `AuthorizationPolicy` CRs; `PUT /policy` and `DELETE /policy` need `list`) |
| `k8s/policy-model-store-statefulset.yaml` | `aiac-policy-model-store` StatefulSet (Policy Model Store container) + `volumeClaimTemplate` (1 Gi, `ReadWriteOnce`, mounted at `/data`) + headless Service + `aiac-policy-model-store-service:7074` ClusterIP Service |
| `k8s/agent-deployment.yaml` | `aiac-agent-config` ConfigMap + `aiac-agent` ServiceAccount, ClusterRole (pods `get`/`list`, services `get`, deployments `get`, agentcards `list`; `get` on `configmaps` for check #2 in the service namespaces; `get` on `authorizationpolicies` for check #4 on the `default` CR in the bundle-service namespace) and ClusterRoleBinding + Agent Pod Deployment (`aiac-init` init container + AIAC Agent container) + `aiac-agent-service:7070` ClusterIP Service |
| `k8s/event-broker-deployment.yaml` | Event Broker Pod Deployment (NATS JetStream) + ClusterIP Service |
| `k8s/rag-statefulset.yaml` *(pending)* | **Status: not built yet** — no manifest. RAG StatefulSet (ChromaDB + RAG Ingest Service + Policy Guardrails Agent containers) + 1 Gi PVC template + ClusterIP Service (ChromaDB + RAG Ingest Service ports only — the Policy Guardrails Agent is pod-local, not on the ClusterIP Service) |

Both Interface Pod containers mount `aiac-pdp-config` (KEYCLOAK_URL, KEYCLOAK_REALM, KEYCLOAK_ADMIN_REALM) as env vars; only the IdP Configuration Service container also mounts `keycloak-admin-secret` (KEYCLOAK_ADMIN_USERNAME, KEYCLOAK_ADMIN_PASSWORD) and uses `KEYCLOAK_ADMIN_REALM` (ignoring `KEYCLOAK_REALM`). The PDP Policy Writer (`aiac-pdp-policy-opa`) needs no Keycloak credentials — it server-side-applies one `AuthorizationPolicy` CR per managed service, with the `aiac-pdp-policy-writer` ServiceAccount and RBAC. It writes a `.rego` dump to `REGO_OUTPUT_DIR` (default `/rego`) only when `POLICY_WRITER_DUMP_REGO` is truthy. The Policy Model Store container mounts `aiac-policy-model-store-config` for `SERVICEPOLICY_DB_PATH` (default `/data/policy_model.db`) — no Kubernetes API access or RBAC required.

### Docker images

Built by the `.github/workflows/build.yaml` CI matrix (pushed to ghcr.io), or locally:

```bash
# Build IdP Configuration Service (Rossoctl Interface Pod container 1)
docker build -f src/aiac/idp/service/configuration/keycloak/Dockerfile -t aiac-pdp-config:latest src/aiac/idp/service/configuration/keycloak/

# Build PDP Policy Writer — OPA (Rossoctl Interface Pod container 2; writes per-service AuthorizationPolicy CRs)
docker build -f src/aiac/pdp/service/policy/opa/Dockerfile -t aiac-pdp-policy-opa:latest src/

# Build Policy Model Store (deployed as StatefulSet aiac-policy-model-store)
docker build -f src/aiac/policy/model_store/service/Dockerfile -t aiac-policy-model-store:latest src/

# Build Agent (the same image also runs the aiac-init init container)
docker build -f src/aiac/agent/controller/Dockerfile -t aiac-agent:latest src/

# Build the custom Keycloak image with the AIAC SPI listener (D32, D33; see keycloak-spi/README.md,
# or use make -C keycloak-spi image)
docker build -t aiac-keycloak-event-listener:latest keycloak-spi/

# Status: not built yet — the two source directories below do not exist.
# Build RAG Ingest Service
docker build -t aiac-rag-ingest:latest aiac/rag-ingest/

# Build Policy Guardrails Agent
docker build -t aiac-policy-guardrails:latest aiac/policy-guardrails/
```

The Event Broker uses the official `nats` Docker image with JetStream enabled (`-js` flag). No custom build required.

The Keycloak deployment is outside this repo. Its image reference must point at the `aiac-keycloak-event-listener` image, and the Keycloak pod needs `NATS_URL` (see [keycloak-spi/README.md → Install](../../keycloak-spi/README.md#install)). On the live platform both were set with `kubectl` on 2026-10-08, not in the chart values, so a `helm upgrade` of the chart puts back the stock Keycloak image and removes `NATS_URL`. Until the chart values have them, run the install step again after each upgrade.

### `aiac-pdp-config` ConfigMap template

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: aiac-pdp-config
  namespace: aiac-system
data:
  KEYCLOAK_URL: "http://keycloak-service.keycloak.svc:8080"
  KEYCLOAK_REALM: "rossoctl"
  KEYCLOAK_ADMIN_REALM: "master"
  AIAC_PDP_CONFIG_URL: "http://aiac-pdp-config-service:7071"
  AIAC_PDP_POLICY_URL: "http://aiac-pdp-policy-service:7072"
  AIAC_POLICY_MODEL_STORE_URL: "http://aiac-policy-model-store-service:7074"
  PLATFORM_SOURCE_CLIENTS: "rossoctl"
  # Added in Phase 2 by issue 4.19 (Event Broker):
  NATS_URL: "nats://aiac-event-broker-service:4222"
  # Added in Phase 3 by issue 4.20 (RAG Pod). Status: not built yet — the live ConfigMap does not have these two keys:
  AIAC_RAG_INGEST_URL: "http://aiac-rag-service:7073"
  AIAC_CHROMADB_URL: "http://aiac-rag-service:8000"
```

`SERVICEPOLICY_DB_PATH` is absent — it belongs to `aiac-policy-model-store-config` (defined in `policy-model-store-statefulset.yaml`), not to the shared ConfigMap. Likewise, `AIAC_GUARDRAILS_URL` and `AIAC_GUARDRAILS_ENABLED` (RAG Ingest Service → Policy Guardrails Agent, both pod-local) belong to the RAG Pod's own ConfigMap, not the shared `aiac-pdp-config` — no component outside the RAG Pod calls the Policy Guardrails Agent.

### `aiac-policy-model-store-config` ConfigMap template

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: aiac-policy-model-store-config
data:
  SERVICEPOLICY_DB_PATH: "/data/policy_model.db"
```

Update `KEYCLOAK_URL` and `KEYCLOAK_REALM` for the target environment before applying.

### `aiac-agent-config`

`AIAC_AC_MODEL` is in the `aiac-agent-config` ConfigMap (`k8s/agent-deployment.yaml`). AIAC has no Helm chart.

```yaml
data:
  AIAC_AC_MODEL: "RBAC"   # names a modeling paradigm (RBAC/ABAC/REBAC); no code reads it
```

Start check #4 reads the `default` CR in the namespace `AIAC_BUNDLE_SERVICE_NAMESPACE` (default `rossoctl-system`).

### Platform prerequisites (operator)

- **The combiner (D20).** In an AIAC setup, the global combiner (the `default` `AuthorizationPolicy` in the bundle-service namespace) must deny a pod that has no client CR. Its two request packages must not have `client_ok if not data.authbridge.client.inbound.request` and `client_ok if not data.authbridge.client.outbound.request`. Start check #4 is an allowlist: each rule of `client_ok` in these packages must be `client_ok if data.authbridge.client.<direction>.request.allow` or `default client_ok := false`. The response packages keep the default. The combiner is rendered only with `bundleService.enabled=true`.
- **The upstream chart value.** An opt-in operator chart value, `bundleService.defaultPolicy.requireClientPolicy` (default `false`), omits those two lines when it is `true`. Until that value exists, `k8s/opa-kind-enable.sh` applies a changed `default` CR after the install. A `helm upgrade` of the operator reverts it, and start check #4 then stops the Controller.
- **The sidecar on tools.** The operator injects the AuthBridge sidecar into a tool pod only when `injectTools` is on (default off). The Kind overlay sets `injectTools=true`. AIAC needs it: onboarding check #1 covers every tool.
- **The namespace pipelines.** The `authbridge-runtime-config` ConfigMap of each service namespace must have `jwt-validation` and `opa` in the inbound pipeline, and also `mcp-parser` for a tool. Each required plugin keeps the default `on_error: enforce`. Onboarding check #2 finds a missing plugin, or one with `on_error: off` or `observe`.
- **Pod restarts.** The webhook injects the sidecar only on pod CREATE. After a change to the pipeline or to `injectTools`, restart the agent pods and the tool pods (`rossoctl.io/type=agent` and `rossoctl.io/type=tool`).
- **The username precondition (D31).** The CRs key users by username, and `sub` is the username. So usernames must be unique, must not change and must never be used again. Keep `editUsernameAllowed: false` and `registrationAllowed: false` in the realm (the operator's realm template sets `registrationAllowed: false`; it does not set `editUsernameAllowed`, so that value is `false` only by the Keycloak default). An admin must never create a deleted username again: the new user would get the grants of the old user until AIAC writes the CRs again.
- **The login clients (D31).** Each login client that calls AIAC agents directly must be in `PLATFORM_SOURCE_CLIENTS` (the `aiac-pdp-config` ConfigMap, default `rossoctl`). The IdP Configuration Service then links `aiac-username-sub` to it, so that the login token has `sub` = the username. The same setting also makes the client a platform client of the source gate (PDP Policy Writer). There is no manual `sub` mapper step: do not add a `sub` client mapper to a login client. The password grant of the test harness and of manual user-token probes needs Direct Access Grants on `rossoctl`. The system-test fixture enables it (`hold_direct_access_grants`, once per session, before its first mutation) and turns it off again at session end if it turned it on and no other live run holds it; a client attribute records the holder runs with an expiry, so concurrent runs do not turn it off under each other and a later run undoes a killed run. A manual probe needs it set by hand ([`k8s/opa-kind-runbook.md`](../../k8s/opa-kind-runbook.md#direct-access-grants-on-the-login-client)).
- **The legacy token exchange (optional hardening).** AIAC does not need the Keycloak feature `token-exchange` (V1) to be off: the AuthBridge requests go to the standard exchange (V2), and a request that V1 handles still gets `sub` = the username for an onboarded target (§6). Keycloak recommends to turn V1 off, because then a request that V2 declines fails with `400` ("Standard token exchange is not enabled for the requested client") and does not silently go to a different engine. `KC_FEATURES` is in the Keycloak deployment of the rossoctl platform, not in this repo. If V1 stays on, AIAC needs no change.

Detail: [`k8s/opa-kind-runbook.md`](../../k8s/opa-kind-runbook.md).

---

## 9. Testing

Tests live in `test/` (Testing) and `eval/` (Evaluation); selection is marker-only. To run a lane, see [`docs/agents/test.md`](../agents/test.md).

### Unit tests

| Target | What to mock | What to assert |
|--------|-------------|----------------|
| IdP Configuration Service endpoints | `KeycloakAdmin` methods (return fixture dicts) | Correct JSON response, 502 on Keycloak error; the reads of one service (`GET /services/{id}` and its `/roles`, `/scopes`, `/discovery-token`) and `GET /roles/{name}/composites` give `404` on a Keycloak `404` (D33); `POST /services/{id}/subject-scope` (D31) creates `aiac-username-sub` with no `aiac.managed` marker and adds the `username-to-sub` mapper with the exact config, changes an existing wrong `username-to-sub` mapper back (a `PUT` for a wrong config; a delete and an add for a wrong type; a mapper with another name is not changed), is idempotent (an existing scope, mapper or link; a `409` of a concurrent create or mapper add), moves an optional link to a default link, and gives `409` on a scope that has the marker; the same call links the scope as a default scope to each login client of `PLATFORM_SOURCE_CLIENTS` (found by clientId; each configured client; blank entries dropped, unset or all blank gives `rossoctl`; an optional link moved to default; idempotent), adds no client mapper and no realm default, skips a login client that is not in the realm, and gives `502` on a Keycloak error of that link; the service startup makes the same link when `KEYCLOAK_REALM` is set, skips it when it is not set, and does not crash on a Keycloak error or when Keycloak is not ready; `GET /services/{id}/scopes` lists every default scope of the client, built-ins included, with that client as `serviceId`; with the live default-scope shape (`id` and `name` only), an `aiac.managed` scope that two clients link is listed for each of them, with that client as `serviceId`, and gives no `409` (D32); the delete guards keep a shared scope or role while another owner or member is left |
| PDP Policy Writer (OPA) endpoints | Kubernetes CR write (`AuthorizationPolicy`) | 204 on success, 502 on CR write error; 422 on a `POST` or `PUT` body with no `services`, with no CR write and no CR delete; a bad service id is logged and skipped, not a 400 (`POST` and `PUT` skip that entry and write the others, `DELETE /policy/services/{id}` has nothing to delete); a tool CR (name and namespace from `identity_ref`, the managed-by label, both request packages); `POST` upserts one CR per entry; `PUT` also deletes the stale labelled CRs and keeps the CRs without the label; `DELETE /policy/services/{id}` counts a 404 as success |
| The rendered Rego (`opa eval`; skips without `opa`) | No mock needed | Tool inbound: a granted `tools/call` passes, an ungranted one is denied, a deny vetoes an allow, the session messages pass only for a granted caller or for the tool's own client (the self-discovery rule, which never allows `tools/call`), other MCP methods are denied, a request with no identity is denied. Agent inbound: agent-level; a platform client passes the source gate; a deny vetoes an allow; a request with no identity is denied. The outbound pass-through allows. The changed combiner: no client package → deny; a client package that allows → allow; the namespace tier works as before |
| Policy Model Store endpoints | SQLite `:memory:` database | Correct read/write/delete; 404 on missing service; 502 on SQLite write error; 503 on SQLite open/query failure at `/health`; `GET /policy/services` with no `role` returns every SPM |
| `aiac.policy.model_store.library` functions | Policy Model Store HTTP endpoints | Correct method + path per function; returns typed model on read; `RuntimeError` on non-2xx; default URL fallback |
| `aiac.policy.model` | No mock needed | `extra='ignore'` drops unknown fields; an SPM round-trips through `model_dump(mode="json")` / `model_validate` with typed `Role` / `Scope` values preserved; a `PolicyModel` body parses to its `services`, and a body with no `services` is rejected; an unknown field of a `PolicyModel` body is ignored; `project_inbound` puts the user edges of an SPM into the user gate and the agent edges into the calling-agent gate, and its identity maps are effect-agnostic; `RoleHolders` gives an `Agent`-kind role the live services that hold it (a quarantined or deleted service is not a holder) and a `User`-kind role the current members from `get_roles()` (a role that is not listed has no holder), and merges the copies of a shared role (D32); a role that a service in the catalog holds is an agent role whatever the kind of the edge, and the focus service is live also while it is disabled |
| `aiac.idp.configuration.api` functions | IdP Configuration Service HTTP endpoints | Returns correct Pydantic model instances; `IdPHTTPError` (a `RuntimeError` that keeps `.status` and `.response`) on non-2xx; a `5xx` is retried up to `UPSTREAM_MAX_RETRIES` times after the first attempt and a `4xx` is not retried (D33); default URL fallback; `get_subjects_by_role` sends `role_id`; `get_services_by_role` / `get_services_by_scope` filter `get_services()` client-side; `link_subject_scope` sends `POST /services/{id}/subject-scope` and returns a `Scope` with `aiac_managed` = `False` (D31); `create_service_scope` / `create_service_role` reuse an object of the same name, also after a `409` (read again by name), and log a `WARNING` when its description is not the same, with no Keycloak update (D32); they return `created` = `True` only for a create, `False` for a reuse and a `409` reuse (REJ-02) |
| `aiac.pdp.policy.library` functions | PDP Policy Writer HTTP endpoints | Correct serialisation; correct method + path for `apply_policy` (`POST`), `replace_policy` (`PUT`), `delete_service_cr` (`DELETE /policy/services/{id}`) and `delete_policy` (`DELETE`); `RuntimeError` on non-2xx; default URL fallback |
| `aiac.policy.computation` | `aiac.idp.configuration.api`, `aiac.policy.model_store.library`, `aiac.pdp.policy.library` (import-boundary mocks) | Correct `apply_service_policy` calls per changed SPM; additive merge preserves existing rules; no duplicate rule insertion; `apply_policy` called once after all writes (not at all when the model is empty), with the policy model for the affected services only; the managed set; the zero-rule focus SPM is stored; the affected set; `quarantine` and `decommission` call `delete_service_cr` for agents and tools; `drop_bootstrap` calls `delete_service_cr` only for a service that has no stored SPM; each entry point (`compute_and_apply`, `quarantine`, `decommission`, `resync`, `bootstrap`, `drop_bootstrap`, `rerender_role`) holds the PCE lock; the resync writes every CR with `replace_policy`, leaves out the services that are not live (disabled, or absent from the IdP catalog), and quarantines the disabled ones; `bootstrap` writes the CR of a tool and stores no SPM; an unmarked scope (the D31 subject scope) is never an owned scope; the CRs get the role holders from the current `get_services()` and `get_roles()`, not from the stored `actorIds` (a later holder is added and a removed holder goes, with no new rules; a user who loses a role loses access); the routing guard keeps a shared `Agent`-kind role that has at least one live holder; `rerender_role` writes the live SPMs that use the role with no SPM write and no PRB call, and the resync gives the same result when the event is missed (D32); a run that lifts a quarantine deploys every live SPM that has an edge of a role of the focus service, with the focus as a holder again, and writes only those whose stored holders are stale, and `on_applied` runs under the PCE lock only after a successful run (D32 (b)); a run deploys every SPM that it touches (D32 (d)); a decommission renders again every CR that can still name the removed service, and a removal changes the store last, so its retry does the whole teardown again; each writing operation reads the IdP one time under the PCE lock; a render that writes no SPM (the resync, `rerender_role`, the read model) seeds the identity of the SPM from the catalog; exceptions logged and re-raised (propagate to the caller) |
| Keycloak SPI listener (Java, `keycloak-spi/`, `mvn test`) | `KeycloakSession`, `KeycloakTransactionManager` and the jnats `Connection` (Mockito); Keycloak's own `DefaultKeycloakTransactionManager` (test scope) | `SubjectMapper` gives the subject of each event; the publish comes only at the commit of the after-completion transaction, after the main commits; a rollback, a failed main commit, or a main commit that fails after another one, publishes nothing; with no active transaction the event is published at once; a publish failure does not throw; an event after the provider's transaction finished is dropped with a warning (D33); a `REALM_ROLE_MAPPING` `CREATE` or `DELETE` event on `users/{id}/role-mappings/realm` gives one `aiac.apply.role-members.{role-id}` for each role in the representation, and a missing or bad representation, a group path, a client-role mapping and a group membership event give no subject (D32) |
| Event Broker NATS consumer | NATS message delivery (mock `nats-py` subscription) | Correct handler dispatched per subject; ack issued on success; no ack on handler exception; a not-ready error (`ServiceNotVisibleError`, `WorkloadNotReadyError`, `AgentCardNotReadyError`) below `MAX_DELIVER` gets a nak with a delay, and a failed nak leaves the message unacked (D33); `aiac.apply.role-members.{role-id}` calls the PCE `rerender_role` and no PRB; before it subscribes, the consumer start updates an existing durable consumer to the config of the code (with `aiac.apply.role-members.*` in the filter subjects; `add_consumer` only when the filter subjects, the ack policy, `max_deliver` or `ack_wait` are different), and `subscribe()` creates a missing consumer (D32) |
| Event Broker DLQ | NATS max redelivery exceeded | Message routed to `aiac.apply.dlq` after 5 failures (a permanent failure: on the first delivery) |
| Init container health-check | HTTP 4xx then 200 sequence; NATS TCP refused then connected | Exits 0 only after NATS, IdP and PDP are healthy (RAG Ingest only when `AIAC_RAG_INGEST_URL` is set); `add_stream` called with correct config |
| Policy Guardrails Agent endpoints | ChromaDB (context reads) | TBD — pending the verification endpoint and verdict contract. **Status: not built yet** — no code. |
| AIAC Agent | IdP library (`Configuration`), Policy Store library, PCE, Kubernetes API, the LLM seam (`_structured_call`) | Route dispatch and status codes; consumer ack/DLQ; the first IdP read of an onboarding reads a `404` again for a bounded time, then gives `502` (`ServiceNotVisibleError`, D33); Provision; Provision links the subject scope (`link_subject_scope`, D31) for agents and tools, before `set_service_type`, keeps it out of the created-manifest, and gives `502` (no type set) on a failed link; Provision puts into the created-manifest only what the library reports as created, so the loser of a create race (REJ-02) does not record, and its rollback does not delete, the object of the winner; the resolver takes the kind of each candidate role, and of each child of a composite own role, from the catalog (D32); the onboarding route and the consumer call only `onboard_and_apply`, which gives `reenable_service` to `compute_and_apply` as `on_applied` (no re-enable when `compute_and_apply` raises); a NATS redelivery reads the client one time, with no wait; the unmarked subject scope is neither an own scope nor an other scope of the PRB; Service Policy Builder rule sets; the resolver merges the holders of a shared role, and the PRB prompt lists a shared scope once while the assembly gives one rule for each owner's copy (D32); `POST /apply/role-members/{role_id}` calls `rerender_role` (D32); rollback + `quarantine` on a build failure (the rollback never deletes the subject scope); conflict `422`; the start sequence (check #4, then the resync, then the NATS consumer; a failed check #4 or a failed resync stops the Controller); the onboarding checks #1, #2 and #6 run for every service before the bootstrap, Provision and the PRB (#2 needs an enforcing `jwt-validation` inbound for every service and does not check the outbound pipeline), give `409`, are permanent in the consumer (DLQ at the first delivery) and run no rollback and no quarantine; a tool gets the bootstrap before Provision; a failure that runs no quarantine (a `502` from Provision, a build error that is not a rollback error, a failed `compute_and_apply`) calls `drop_bootstrap` for a bootstrapped tool only, and a failed `drop_bootstrap` does not hide the original error; a rollback error from Provision still runs the rollback and the quarantine; the read-only route gives `200` or `404` (`test/unit/agent/`) |

### Integration tests

Offline: several AIAC units in one process, with no cluster, no Keycloak and no LLM endpoint. The tests live under `test/integration/` (a mirror of `src/aiac/`) and have `pytestmark = pytest.mark.integration`.

| Target | What to mock | What to assert |
|--------|-------------|----------------|
| Shared roles and scopes (D32): `test/integration/policy/computation/test_shared_roles.py` | Fakes behind the library seams (`fakes.py`): Keycloak behind `Configuration`, the Policy Model Store, the Kubernetes API of the writer; the PRB LLM seam (`_structured_call`) is stubbed. A call that gets past a fake fails the test | The real focal resolver, Service Policy Builder (with the real PRB graphs), PCE (`compute_and_apply`, `rerender_role`, `resync`) and PDP Policy Writer render work together. Across namespaces (two agents and two tools with the same workload names in `team1` and `team2`) and in one namespace (two agents with different workload names in `team1` that hold one role; the second assignment is made directly, as an admin does in Keycloak): every holder is in `source_roles` of every tool CR that grants or denies the role, for each onboarding order; each owner's SPM gets the rule for its own copy; the PRB prompt lists a shared scope once. A user who gets a role gets access and a user who loses it loses access, and a later holder appears and a removed holder goes, through the role-mapping event and through the resync. A self-mapping (D32), across namespaces and through an admin-assigned role in one namespace, reaches the PRB prompt, and a grant on it gives every holder access to each copy, its own copy included. The role-members event of a Provision role mapping puts a new holder into the CR of a callee that its onboarding routes no rule to. A grant or a deny on one copy of a shared scope decides only on that copy. Each case of the first four fails on the code before D32 |
| The lift of a quarantine (D32): `test/integration/policy/computation/test_quarantine_lift.py` | The harness of `test_shared_roles.py` (the same fakes and the stubbed PRB LLM seam) | A failed onboarding of one holder of a shared role quarantines it, and a successful re-onboarding (the focus service, still disabled; the test drops the role-members event of the Provision re-map, which Keycloak sends also for a mapping that is already there) lifts the quarantine. Right after the lift, each callee CR of the shared role names the lifted holder again, also a callee that the lift routes no rule to. When every holder is quarantined, each lift gives the role back to the lifted holder only. The resync after the lift gives the same CRs. The lift writes a callee whose stored snapshot is stale, so a later loss of the role with no event takes the holder out of that CR at the next run that touches it. The lift of a service that holds no shared role deploys only what its run changed. The re-enable is the `on_applied` of the lift run, so a role-members event after the lift keeps the lifted holder in the callee CRs. After a failed re-enable (the run raises, and the client stays disabled), the next render takes the holder out. While every holder of a shared role is quarantined, a callee that no lift routes a rule to keeps the edges of the role, and the lift gives them back |
| Decommission of a holder of a shared role (D32 (b)): `test/integration/policy/computation/test_decommission_shared.py` | The harness of `test_shared_roles.py` | An admin maps the shared role to `review-agent` after its SPM was written, and the event puts `review-agent` in the CRs. A decommission of `review-agent` takes it out of every CR of the role at once, and writes only the delete of `SPM(review-agent)`. A decommission that fails at the redeploy (one CR patch fails) keeps `SPM(review-agent)`, and its retry takes `review-agent` out of every CR of the role |
| Snapshot repair (D32 (d)): `test/integration/policy/computation/test_snapshot_repair.py` | The harness of `test_shared_roles.py` | A `rerender_role` puts a later holder in the tool CR (no write). The holder loses the role with no event. A re-onboarding whose rule on the tool is a duplicate takes the holder out of the CR |

### System tests

Require a live rossoctl/Kind cluster with the AuthBridge OPA pipeline wired in (see `k8s/opa-kind-runbook.md`), a live Keycloak instance, and an LLM endpoint. Controlled by env vars (the repo-root `.env`):

| Variable | Description |
|----------|-------------|
| `KEYCLOAK_URL` | Keycloak base URL |
| `KEYCLOAK_ADMIN_USERNAME` | Admin username |
| `KEYCLOAK_ADMIN_PASSWORD` | Admin password |
| `LLM_BASE_URL` / `LLM_MODEL` / `LLM_API_KEY` | LLM endpoint for onboarding |
| `AIAC_TEST_REALM` | Optional: realm of the live stack (default from the scenario) |

System tests onboard through the in-cluster Controller and assert the deployed OPA plugin's allow/deny on real HTTP requests through AuthBridge. They skip cleanly when the cluster or the env is missing. The own inbound OPA of github-tool decides the tool calls, and the outbound of the agent is a pass-through. A service that has no CR is denied, and a quarantine deletes the CR. After each workload converges, `require_subject_scope` checks that its client links `aiac-username-sub` as a default scope (D31); a missing link is a failure, not a skip. `require_subject_scope` also checks that the login client `rossoctl` links the scope as a default scope (a missing login client, a missing link or an optional link only is a failure). Rung 2 also checks the scope and the links of `rossoctl`, `github-agent` and `github-tool`, that `rossoctl` has no client mapper that writes `sub`, and that the `rossoctl` login token of `dev-user` has `sub` = `dev-user` (`test_subject_scope_linked`), and the `sub` of an exchanged token (`test_exchanged_token_subject_is_username`: the harness exchanges as the agent client with its client secret, the identity that `k8s/opa-kind-enable.sh` gives AuthBridge; it skips only if the agent client uses another client authenticator). `verify_login_subject` checks the login token through `rossoctl`: the fixture first enables Direct Access Grants on `rossoctl` and skips with the cause when it cannot (a missing realm or `rossoctl`, or an admin that cannot manage clients); it skips when it still cannot mint the token, and fails when `sub` is not the username, because the link is an AIAC step. Rung 5 checks that the rollback keeps the scope (`test_rollback_keeps_the_subject_scope`).

### Test & evaluation specifications

Beyond the marker-gated pytest tests above, individual tests are specified **one spec per test** under `docs/testing/` (and, for the evaluation suite, `docs/evaluation/`) — top-level siblings of `specs/`, following the same "one spec per unit" convention the component PRDs use. This section is the dedicated index of those specs (mirroring the Component Summary in §5) and grows as tests are added; each entry is a distinct test with its own spec.

| Integration test | Description | Spec |
|---|---|---|
| PDP Policy Writer — `generate_rego.py` | Standalone launcher (no Docker) that boots the OPA stub locally, applies a policy model through `aiac.pdp.policy.library`, and writes the generated Rego to a known directory for manual inspection. Write-only; not a `@pytest.mark`-tagged test. | [testing/pdp-policy-writer.md](../testing/pdp-policy-writer.md) |
| `policy-pipeline` — `test_policy_pipeline.py` | End-to-end system test of the full identity→policy→enforcement pipeline — onboards `github-agent` + `github-tool` through the in-cluster UC-1 Controller (upserting the `AuthorizationPolicy` CRs) and asserts the deployed OPA plugin's allow/deny on real requests through AuthBridge. No `.rego` dump. `@pytest.mark.system`. | [testing/policy-pipeline.md](../testing/policy-pipeline.md) |
| `uc1-onboarding-pipeline` — a **ladder** of UC-1 onboarding tests | Discovery-driven sibling of `policy-pipeline` validating the **phase-1** deliverable against **one** in-cluster AIAC stack (CR-backed writer, single abstract `policy.md`): `github-agent` + a simplified `github-tool` are deployed one at a time (each deploy registers a Keycloak client and fires the trigger); three gradual rungs drive **real event-driven UC-1 onboarding** (deploy → Keycloak SPI → NATS) — agent-only, agent→tool, tool→agent — and assert the deployed OPA plugin's allow/deny on real requests through AuthBridge (verdicts from `scenario_uc1.py`). Rungs 2/3 assert onboarding-**order-independence**. A fifth rung covers a failed onboarding (rollback + quarantine). A fourth two-policy rung is **deferred** (two-stack topology discarded). Same scenario facts/tables as `policy-pipeline`; Rego semantically similar (not byte-identical). `@pytest.mark.system`. | [testing/uc1-onboarding-pipeline.md](../testing/uc1-onboarding-pipeline.md) |
| `shared-roles-integration` — `test_shared_roles.py` | The first test of the offline `integration` lane (D32): shared roles and shared scopes from the onboarding to the rendered CR, across namespaces and in one namespace, and the current role holders (agents and users) after a role-members event or a resync. The real resolver, Service Policy Builder, PRB graphs, PCE and writer app run between fakes for Keycloak, the Policy Model Store, the Kubernetes API and the LLM. The same harness runs the other files of the lane: `test_quarantine_lift.py`, `test_decommission_shared.py` and `test_snapshot_repair.py`. `@pytest.mark.integration`. | [testing/shared-roles-integration.md](../testing/shared-roles-integration.md) |
| `staged-gates` — `test_uc1_staged_gates.py` | The untagged unit lane's check of the system harness's staged-gate deciders (the final template, the rollout, the operator log, the AgentCard, the CR content, the probe hints, the onboarding log lines), with no cluster. | [testing/staged-gates-unit.md](../testing/staged-gates-unit.md) |
| `policy-eval-scenarios` — `test_policy_pipeline_eval.py` + guardrail tests | Generalized evaluation suite extending `policy-pipeline`'s single-agent/single-tool proof to ten scenarios: baseline-scale (many entities, names decoupled from roles, one agent→agent delegation grant), missing-details (emergent unreachability/zero-access under deny-by-default, a broad-sounding clause narrowed by an explicit qualifier, wildcard-grant expansion), adversarial-authoring (misleading names/descriptions, an identity/boundary-confusion probe, empty descriptions), and ambiguous-and-contradictory / adversarial-injection-and-edge-cases (whole-document `xfail` checks against the PRB directly, no Keycloak or `opa`). The eight heavy scenarios (scenario modules under `eval/scenarios/`) assert full per-cell `opa eval` truth tables; the two light scenarios assert PRB-level rejection. The eight heavy scenarios carry `@pytest.mark.eval` (the five former `eval_*` markers collapsed into one flat `eval`); the two light guardrail tests live under `test/unit/agent/policy_rules_builder/` and carry `@pytest.mark.llm`. | [evaluation/policy-eval-scenarios.md](../evaluation/policy-eval-scenarios.md) |
| `policy-eval-robustness-consistency` — `test_policy_pipeline_consistency.py` + `test_policy_pipeline_robustness.py` | Companion to `policy-eval-scenarios`, reusing its 8-scenario corpus to check the PRB's raw grant decisions (no OPA/PCE/k8s) for **consistency** (`@pytest.mark.eval`: N repeated runs on the same input, exact grant-set equality) and **robustness** (`@pytest.mark.eval`: two never-blended families, each its own metric — **invariance** under mechanical text/order perturbation and a hand-reworded semantic-sibling corpus under `eval/scenarios_perturbed/`, and **sensitivity** under a deterministic, meaning-changing mechanical edit per scenario (`SENSITIVITY_EDITS`) — all checked against the truth-table oracle). Mechanical-tier invariance/sensitivity feed the committed trend log; semantic-tier sensitivity is future work (#2467). No Keycloak/`opa` needed — only `LLM_BASE_URL`/`LLM_MODEL`/`LLM_API_KEY`. | [evaluation/policy-eval-robustness-consistency.md](../evaluation/policy-eval-robustness-consistency.md) |
| `policy-eval-correctness-prb` — `test_policy_pipeline_correctness_prb.py` | Companion to `policy-eval-scenarios`/`policy-eval-robustness-consistency`, reusing the same 8-scenario corpus to score the PRB's raw grant/deny output (no OPA/PCE/k8s) against each scenario's truth table via a reusable, effect-aware scorer (`eval/correctness_scorer.py`): precision and recall tracked separately per gate and aggregated, plus a non-gating denial-precision figure for explicit `Deny` rules. `@pytest.mark.eval`, zero-tolerance over-grant gate; under-grants/incorrect denials reported only. No Keycloak/`opa` needed — only `LLM_BASE_URL`/`LLM_MODEL`/`LLM_API_KEY`. | [evaluation/policy-eval-correctness-prb.md](../evaluation/policy-eval-correctness-prb.md) |
| `policy-eval-correctness-e2e` — `test_policy_pipeline_correctness_e2e.py` | Companion to `policy-eval-correctness-prb`, scoring the same 8-scenario corpus and the same reusable scorer one layer further downstream: real Keycloak provisioning → real Policy Rules Builder → real Policy Computation Engine → real `opa eval` against the rendered Rego, sourced from the data maps of the rendered inbound Rego of each agent and tool (`subject_role_allow/deny_scopes`, `source_role_allow/deny_scopes`) rather than per-pair decision probing. `@pytest.mark.eval`, same zero-tolerance over-grant gate. The shared `pipeline` fixture (`eval/test_policy_pipeline_eval.py`, also used by the other eval suites) now provisions all 8 scenarios concurrently via `ProcessPoolExecutor`. Needs `KEYCLOAK_URL` + admin creds + `LLM_BASE_URL`/`LLM_MODEL`/`LLM_API_KEY`, plus `opa` on `PATH`. | [evaluation/policy-eval-correctness-e2e.md](../evaluation/policy-eval-correctness-e2e.md) |
| `policy-eval-scale` — `test_policy_pipeline_scale.py` | Companion to the other four `policy-eval-*` suites, but over a **procedurally generated** (not hand-authored) fixed-100-service corpus with ground truth known by construction (`eval/scale_generator.py`) — hand-authored truth tables don't scale past low double digits of entities. Two independent dimensions, never blended (**total-corpus**: many roles/scopes/services, each PRB decision still modest; **per-decision**: one role/scope facing a very large candidate list in one call), each checked by two check types (**structural**: completeness/no-duplication/no-orphans gated, latency/cost reported-only; **correctness**: the same `correctness_scorer.score_scenario`) at both PRB and end-to-end levels — eight test functions, four trend-log rows. Every independent PRB call is fanned out concurrently (`eval/scale_prb.py`) rather than run sequentially. `@pytest.mark.eval`. PRB-level cases need only `LLM_BASE_URL`/`LLM_MODEL`/`LLM_API_KEY`; end-to-end cases additionally need `KEYCLOAK_URL` + admin creds and `opa` on `PATH`. | [evaluation/policy-eval-scale.md](../evaluation/policy-eval-scale.md) |

Tracking issues (GitHub issues in `rossoctl/aiac`): the live-Keycloak pytest integration tests in [#116](https://github.com/rossoctl/aiac/issues/116); the PDP Policy Writer integration test in [#117](https://github.com/rossoctl/aiac/issues/117); the policy-pipeline integration test in [#118](https://github.com/rossoctl/aiac/issues/118); the UC-1 onboarding pipeline integration-test ladder in [#119](https://github.com/rossoctl/aiac/issues/119) (epic) with rungs [#120](https://github.com/rossoctl/aiac/issues/120), [#121](https://github.com/rossoctl/aiac/issues/121) and [#122](https://github.com/rossoctl/aiac/issues/122) and the deferred two-policy rung [#123](https://github.com/rossoctl/aiac/issues/123).

---

## 10. Conventions and constraints

- Python version: ≥ 3.12 (the images run 3.13)
- Base Docker image: `python:3.13-slim` (pinned by digest)
- Linting: ruff (line length 120, target py312 per root `pyproject.toml`)
- Commits: DCO sign-off required (`git commit -s`); use `Assisted-By` not `Co-Authored-By`
- No auth on IdP Configuration Service, PDP Policy Writer, RAG Ingest Service, Policy Guardrails Agent, or Event Broker — network isolation (ClusterIP + `kubectl port-forward`; the Policy Guardrails Agent additionally has no ClusterIP exposure at all) is the access control mechanism
- The IdP Configuration Service, PDP Policy Writer, Policy Model Store, Agent, and Keycloak SPI images are built by the `.github/workflows/build.yaml` CI matrix. The Event Broker uses the stock `nats` image. The RAG Ingest Service and Policy Guardrails Agent are not built yet
- `aiac/__init__.py` exists and is empty — `aiac` is a regular package, not a namespace package
- NATS consumer must **await** handler completion before issuing ack — fire-and-forget (`asyncio.create_task`) is prohibited; premature ack breaks at-least-once delivery guarantees
- AIAC provisioning marker: every role and client scope AIAC provisions carries the Keycloak attribute `aiac.managed` = `true`, distinguishing AIAC-provisioned entities from Keycloak's built-ins (default client scopes, `default-roles-<realm>`). Realm-role attribute values are lists (`["true"]`), client-scope values are plain strings (`"true"`). The IdP Configuration Service stamps it on create and returns full role representations so it survives reads; the Policy Computation Engine filters on it (`Role.aiac_managed` / `Scope.aiac_managed`) when it seeds each service's own roles and scopes (`owned_roles` / `owned_scopes`) from the catalog, for agents and tools. One exception: the subject scope `aiac-username-sub` (D31) has no marker, because every managed client shares it. So it never becomes an own scope of a service
- Names of the AIAC-provisioned roles and scopes: `<workload>.<tool|skill>` (Provision; an agent whose AgentCard is `Synced=True` with no skills gets `<workload>.access`). The name has no namespace. Provision reuses a role or a scope of the same name, also across namespaces. This is by design (D32): a realm is a tenant, and one policy covers all AIAC-managed services in the realm, so the two `github-tool`s of `team1` and `team2` share their scopes. A reused object keeps its first description; a different new description gives a warning in the log and no Keycloak update
