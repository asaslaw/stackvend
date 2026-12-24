"""PUSH-RECEIVER-INTERNAL (P10-FD281 option A, plan §2.4): the golden compute-cloudrun module's `push_receiver` input.

- `push_receiver = true` is a private workload's push-only service: internal ingress, no IAP, no other invokers, and
  run.invoker for push_service_accounts only. Every other combination fails a precondition at plan.
- `push_receiver = false` (the default) is the previous module: removing the added text gives the previous bytes
  (pinned by sha256), and the one changed expression is `null`, so no attribute is set that was not set before.
- The input is platform-only: in the CI-5 contract table, never in the prompt contract.

The preconditions and grant conditions are evaluated by the real OpenTofu engine without a provider: the module's own
variables.tf and the lines lifted verbatim from its main.tf, on a built-in terraform_data resource. The same module
with the real google provider needs the (untracked) provider mirror and is skipped without it.
"""
import hermetic_guard  # noqa: F401  (first import)

import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
for p in (str(REPO_ROOT / "apps" / "orchestrator-gateway"), str(REPO_ROOT), str(REPO_ROOT / "tests"),
          str(REPO_ROOT / "eval")):
    if p not in sys.path:
        sys.path.insert(0, p)

hcl2 = pytest.importorskip("hcl2", reason="python-hcl2 (gateway requirement) not installed")

from push_receiver_module_delta import pre_push_receiver  # noqa: E402

REL = "infra/modules/compute-cloudrun"
DISK_COPIES = (REL, f"apps/control-center/{REL}")
PAYLOADS = ("shared", "apps/control-center/shared", "apps/orchestrator-gateway/shared", "mcp-servers/terraform/shared")
PREVIOUS_SHA256 = {   # main 276d905e, before this row
    "main.tf": "ca72b37b18da3b119cf849852de1b77b6551e8f57dc54185534516d903d17a99",
    "variables.tf": "6b8120bab0e8c81a755013ab6a66b69323d77bdc25a5759a9b71457f75e76e9a",
}
TOFU = shutil.which("tofu")


def _text(fn, rel=REL):
    return (REPO_ROOT / rel / fn).read_text(encoding="utf-8")


# ------------------------------------------------------------------------------------------------ copies, Do No Harm
@pytest.mark.parametrize("fn", sorted(PREVIOUS_SHA256))
def test_without_the_addition_the_file_is_the_previous_module(fn):
    before = pre_push_receiver(f"{REL}/{fn}", _text(fn))
    assert "push_receiver" not in before
    assert hashlib.sha256(before.encode("utf-8")).hexdigest() == PREVIOUS_SHA256[fn]


@pytest.mark.parametrize("fn", ["main.tf", "variables.tf", "outputs.tf"])
def test_six_copies_are_identical(fn):
    text = _text(fn)
    for rel in DISK_COPIES:
        assert _text(fn, rel) == text, rel
    for rel in PAYLOADS:
        ns = {}
        path = REPO_ROOT / rel / "builtin_modules_payload.py"
        exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), ns)  # noqa: S102 - repo-owned data module
        assert ns["BUILTIN_MODULE_FILES"]["compute-cloudrun"][fn] == text, rel


def test_the_input_defaults_to_false():
    (var,) = [v["push_receiver"] for v in hcl2.loads(_text("variables.tf"))["variable"] if "push_receiver" in v]
    assert var["default"] is False and var["type"] in ("bool", "${bool}")


# ------------------------------------------------------------------------------------------------ contract
def test_the_input_is_in_the_contract_table_and_never_in_the_prompt_contract():
    from developer_agent import contract_inspector as ci
    assert "push_receiver" in ci._EMBEDDED_MODULE_CONTRACTS["compute-cloudrun"]["inputs"]
    assert "push_receiver" in ci._PLATFORM_ONLY_INPUTS["compute-cloudrun"]
    text = ci.get_golden_module_contract("compute-cloudrun", force_refresh=True)
    assert "push_receiver" not in text and "authorized_invoker_members" in text


# ------------------------------------------------------------------------------------------------ real engine, no provider
def _service_lines(main):
    """(attribute lines, lifecycle block) of google_cloud_run_v2_service.app, verbatim."""
    start = main.index('resource "google_cloud_run_v2_service" "app" {')
    life = main.index("\n  lifecycle {\n", start)
    end = main.index("\n  }\n", life) + len("\n  }\n")
    return main[start:life], main[life:end]


def _assigned(lines, name):
    """The right-hand side of the one `name = ...` line."""
    (found,) = [ln.split("=", 1)[1].strip() for ln in lines.splitlines() if ln.split("=", 1)[0].strip() == name]
    return found


def _grant(main, rtype, name, meta):
    start = main.index(f'resource "{rtype}" "{name}" {{')
    return _assigned(main[start:main.index("\n}\n", start)], meta)


MEMBER = "google_cloud_run_v2_service_iam_member"
IAP_MEMBER = "google_iap_web_cloud_run_service_iam_member"
PUSH = '{ "fact.workload_sa_email" = "workload-sa@receiver-test.iam.gserviceaccount.com" }'
RECEIVER = {"push_receiver": "true", "allow_unauthenticated": "false", "enable_direct_iap": "false",
            "authorized_invoker_members": "[]", "ingress": '"INGRESS_TRAFFIC_INTERNAL_ONLY"',
            "push_service_accounts": PUSH}
USERS = '["user:ana@example.com"]'


def _harness(main):
    attrs, lifecycle = _service_lines(main)
    outputs = {
        "ingress": _assigned(attrs, "ingress"), "iap_enabled": _assigned(attrs, "iap_enabled"),
        "invoker_iam_disabled": _assigned(attrs, "invoker_iam_disabled"),
        "public_access": _grant(main, MEMBER, "public_access", "count"),
        "domain_access": f'length({_grant(main, MEMBER, "domain_access", "for_each")})',
        "iap_agent_invoker": _grant(main, MEMBER, "iap_agent_invoker", "count"),
        "iap_agent": _grant(main, "google_project_service_identity", "iap_service_agent", "count"),
        "iap_accessors": f'length({_grant(main, IAP_MEMBER, "iap_accessors", "for_each")})',
        "push_accessors": f'length({_grant(main, IAP_MEMBER, "push_accessors", "for_each")})',
        "push_invokers": _grant(main, MEMBER, "push_invokers", "for_each"),
    }
    return ('resource "terraform_data" "app" {' + lifecycle + "}\n"
            + "".join(f'output "{k}" {{\n  value = {v}\n}}\n' for k, v in outputs.items()))


def _run_block(name, values, body):
    args = "".join(f"    {k} = {v}\n" for k, v in values.items())
    return f'run "{name}" {{\n  command = plan\n  variables {{\n{args}  }}\n{body}}}\n'


def _asserts(*conditions):
    return "".join(f'  assert {{\n    condition     = {c}\n    error_message = "not met"\n  }}\n' for c in conditions)


REFUSED = {
    "public": {"allow_unauthenticated": "true"},
    "with_iap": {"enable_direct_iap": "true"},
    "with_users": {"authorized_invoker_members": USERS},
    "public_ingress": {"ingress": '"INGRESS_TRAFFIC_ALL"'},
    "load_balancer_ingress": {"ingress": '"INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"'},
    "no_push_identity": {"push_service_accounts": "{}"},
}
NO_IAP = ("output.iap_agent_invoker == 0", "output.iap_agent == 0", "output.iap_accessors == 0",
          "output.push_accessors == 0", "output.iap_enabled == false")


def _cases():
    cases = [_run_block("receiver", RECEIVER, _asserts(
        'output.ingress == "INGRESS_TRAFFIC_INTERNAL_ONLY"', "output.invoker_iam_disabled == false",
        "output.public_access == 0", "output.domain_access == 0",
        f"output.push_invokers == tomap({PUSH})", *NO_IAP))]
    cases += [_run_block(f"refused_{n}", {**RECEIVER, **change}, "  expect_failures = [terraform_data.app]\n")
              for n, change in REFUSED.items()]
    # Negatives: a service that is no receiver plans as before, and the old private-without-invokers refusal stands.
    unset = "output.invoker_iam_disabled == null"
    cases.append(_run_block("default_public", {}, _asserts(
        unset, "output.public_access == 1", "length(output.push_invokers) == 0",
        'output.ingress == "INGRESS_TRAFFIC_ALL"', *NO_IAP)))
    cases.append(_run_block("private_iam_with_push", {"allow_unauthenticated": "false",
                                                      "authorized_invoker_members": USERS,
                                                      "push_service_accounts": PUSH},
                            _asserts(unset, "output.domain_access == 1", "length(output.push_invokers) == 1", *NO_IAP)))
    cases.append(_run_block("private_iap_with_push", {"allow_unauthenticated": "false", "enable_direct_iap": "true",
                                                      "authorized_invoker_members": USERS,
                                                      "push_service_accounts": PUSH},
                            _asserts(unset, "output.iap_enabled == true", "output.push_accessors == 1",
                                     "length(output.push_invokers) == 0")))
    cases.append(_run_block("private_without_invokers_still_refused", {"allow_unauthenticated": "false",
                                                                       "push_service_accounts": PUSH},
                            "  expect_failures = [terraform_data.app]\n"))
    return cases


@pytest.mark.skipif(TOFU is None, reason="OpenTofu is not installed")
def test_the_engine_evaluates_the_module_conditions(tmp_path):
    main = _text("main.tf")
    cases = _cases()
    (tmp_path / "variables.tf").write_text(_text("variables.tf"), encoding="utf-8")
    (tmp_path / "main.tf").write_text(_harness(main), encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "receiver.tftest.hcl").write_text(
        'variables {\n  project_id            = "receiver-test"\n  product_id            = "shop"\n'
        '  service_account_email = "workload-sa@receiver-test.iam.gserviceaccount.com"\n}\n' + "".join(cases),
        encoding="utf-8")
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1"}
    out = ""
    for args in (["init", "-backend=false", "-input=false", "-no-color"], ["validate", "-no-color"],
                 ["test", "-no-color"]):
        done = subprocess.run([TOFU, *args], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=180)
        out = done.stdout + done.stderr
        assert done.returncode == 0, out[-4000:]
    assert f"{len(cases)} passed, 0 failed" in out, out[-4000:]


# ------------------------------------------------------------------------------------------------ real provider schema
PROD_TOFU = REPO_ROOT / "eval" / ".tools" / "tofu-1.9.0" / "tofu"
PROD_MIRROR = REPO_ROOT / "eval" / ".tofu-mirror-prod"
PROVIDER_TEST = 'mock_provider "google" {}\nmock_provider "google-beta" {}\n\n' + 'variables {\n' \
    '  project_id            = "receiver-test"\n  product_id            = "shop"\n' \
    '  service_account_email = "workload-sa@receiver-test.iam.gserviceaccount.com"\n}\n' + _run_block(
        "receiver", RECEIVER, _asserts(
            "google_cloud_run_v2_service.app.iap_enabled == false",
            "google_cloud_run_v2_service.app.invoker_iam_disabled == false",
            'google_cloud_run_v2_service.app.ingress == "INGRESS_TRAFFIC_INTERNAL_ONLY"',
            f"length({MEMBER}.public_access) + length({MEMBER}.domain_access) == 0",
            f"length({MEMBER}.push_invokers) == 1",
            f"length({IAP_MEMBER}.iap_accessors) + length({IAP_MEMBER}.push_accessors) == 0")) + _run_block(
        "default", {}, _asserts("google_cloud_run_v2_service.app.invoker_iam_disabled == null"))


@pytest.mark.skipif(not (os.access(PROD_TOFU, os.X_OK) and PROD_MIRROR.is_dir()),
                    reason="production column eval/.tools/tofu-1.9.0/tofu + eval/.tofu-mirror-prod (untracked) not present")
def test_the_module_plans_a_receiver_with_the_production_provider(tmp_path):
    from stackvend_eval.tofu_runner import TofuRunner
    runner = TofuRunner(tmp_path / "runner", PROD_MIRROR, tofu_bin=str(PROD_TOFU))
    if not runner.mirror_ready:
        pytest.skip(f"production mirror not verified: {runner.mirror_manifest['status']}")
    wd = tmp_path / "compute-cloudrun"
    (wd / "tests").mkdir(parents=True)
    for fn in ("main.tf", "variables.tf", "outputs.tf"):
        (wd / fn).write_text(_text(fn), encoding="utf-8")
    (wd / "tests" / "receiver.tftest.hcl").write_text(PROVIDER_TEST, encoding="utf-8")
    for args in (["init", "-backend=false", "-input=false", "-no-color"], ["validate", "-no-color"],
                 ["test", "-no-color"]):
        r = runner._run(args, cwd=wd)
        assert r.returncode == 0, (r.stdout + r.stderr)[-4000:]
