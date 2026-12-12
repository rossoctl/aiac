"""The rebuild procedure's one-time move of the retry knobs (``k8s/aiac-deployment-guide.md``,
"Rebuild the Agent"): the jq program the guide runs on the live ConfigMap, run here on chosen
ConfigMaps. It needs ``jq`` on ``PATH``, as the procedure does; without it the tests skip.

A live retry knob that counts attempts (aiac before sentry) moves once to sentry's count, the
retries after the first attempt; a ConfigMap that already counts retries is not moved again,
whether it carries the ``RETRY_BUDGETS_COUNT`` marker or was deployed from a commit of the sentry
refactor before the marker came (its last applied manifest has the ``2`` values)."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

_GUIDE = Path(__file__).resolve().parents[3] / "k8s" / "aiac-deployment-guide.md"
_LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration"

pytestmark = pytest.mark.skipif(shutil.which("jq") is None, reason="jq is not on PATH")


def _program() -> str:
    """The jq program the guide's rebuild block reads the live ConfigMap with."""
    found = re.search(
        r"LIVE=\$\(kubectl get configmap aiac-agent-config -n aiac-system -o json \| jq -c '(.*?)'\)",
        _GUIDE.read_text(),
        re.DOTALL,
    )
    assert found, "the rebuild block's jq program is not in the guide"
    return found.group(1)


def _moved(data: dict[str, str], applied: dict[str, str] | None = None) -> dict[str, str]:
    configmap: dict = {"data": data, "metadata": {}}
    if applied is not None:
        configmap["metadata"]["annotations"] = {_LAST_APPLIED: json.dumps({"data": applied})}
    out = subprocess.run(
        ["jq", "-c", _program()], input=json.dumps(configmap), capture_output=True, text=True, check=True
    )
    return json.loads(out.stdout)


_ATTEMPTS = {"UPSTREAM_MAX_RETRIES": "3", "LLM_MAX_RETRIES": "3"}  # the manifest before sentry
_RETRIES = {"UPSTREAM_MAX_RETRIES": "2", "LLM_MAX_RETRIES": "2"}  # the manifest since sentry


def test_an_attempt_count_moves_to_a_retry_count_once():
    out = _moved(dict(_ATTEMPTS), applied=dict(_ATTEMPTS))
    assert out == {**_RETRIES, "RETRY_BUDGETS_COUNT": "retries"}
    assert _moved(out, applied=dict(_RETRIES)) == out


def test_a_cluster_deployed_before_the_marker_from_a_retry_count_manifest_is_not_moved_twice():
    out = _moved(dict(_RETRIES), applied=dict(_RETRIES))
    assert out == {**_RETRIES, "RETRY_BUDGETS_COUNT": "retries"}


def test_an_attempt_count_kept_through_a_rebuild_on_the_retry_count_manifest_still_moves():
    # Rebuilt before the marker came: the apply wrote the "2" manifest, the patch put the live "3" back.
    out = _moved({"UPSTREAM_MAX_RETRIES": "3", "LLM_MAX_RETRIES": "5"}, applied=dict(_RETRIES))
    assert out == {"UPSTREAM_MAX_RETRIES": "2", "LLM_MAX_RETRIES": "4", "RETRY_BUDGETS_COUNT": "retries"}


def test_with_no_last_applied_manifest_an_unmarked_value_moves():
    assert _moved(dict(_RETRIES)) == {
        "UPSTREAM_MAX_RETRIES": "1",
        "LLM_MAX_RETRIES": "1",
        "RETRY_BUDGETS_COUNT": "retries",
    }


def test_a_marked_configmap_is_never_moved():
    marked = {**_RETRIES, "LLM_MAX_RETRIES": "7", "RETRY_BUDGETS_COUNT": "retries"}
    assert _moved(dict(marked), applied=dict(_ATTEMPTS)) == marked


def test_an_unreadable_last_applied_manifest_is_none():
    configmap = {"data": dict(_ATTEMPTS), "metadata": {"annotations": {_LAST_APPLIED: "not json"}}}
    out = subprocess.run(
        ["jq", "-c", _program()], input=json.dumps(configmap), capture_output=True, text=True, check=True
    )
    assert json.loads(out.stdout) == {**_RETRIES, "RETRY_BUDGETS_COUNT": "retries"}
