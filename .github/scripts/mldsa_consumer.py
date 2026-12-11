# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.
"""Build and run the public API tests outside the checkout against its exact Git revision."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

SDK = "github.com/AzureAD/microsoft-authentication-library-for-go"
TEST = "TestMLDSACertificateAssertion"


def run(*args, cwd, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True).strip()


def main(revision, work):
    repo = Path(__file__).resolve().parents[2]
    if not re.fullmatch("[0-9a-f]{40}", revision) or revision != run("git", "rev-parse", "HEAD", cwd=repo):
        raise ValueError("reviewed revision must equal the checkout HEAD")
    if work == repo or repo in work.parents:
        raise ValueError("consumer must be outside the SDK checkout")
    work.mkdir(parents=True, exist_ok=False)
    mirror = work / "sdk.git"
    run("git", "init", "-q", "--bare", mirror, cwd=work)
    run("git", "--git-dir", mirror, "fetch", "-q", "--tags", repo, revision + ":refs/heads/reviewed", cwd=work)
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOFLAGS="", GOMODCACHE=str(work / "modules"),
               GOPRIVATE=SDK, GONOPROXY=SDK, GONOSUMDB=SDK, GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0", GIT_CONFIG_COUNT="2", GIT_ALLOW_PROTOCOL="file",
               MSAL_GO_VERIFY_WITH_NODE="1")
    # Only the SDK's Git transport is local. Other modules use the normal public proxy and checksum DB.
    for i, suffix in enumerate([".git", ""]):
        env[f"GIT_CONFIG_KEY_{i}"] = f"url.{mirror.as_uri()}.insteadOf"
        env[f"GIT_CONFIG_VALUE_{i}"] = "https://" + SDK + suffix
    app = work / "consumer"
    app.mkdir()

    def go(*args):
        return run("go", *args, cwd=app, env=env)

    go("mod", "init", "example.invalid/mldsa-consumer")
    downloaded = json.loads(go("mod", "download", "-json", SDK + "@" + revision))
    if downloaded["Origin"]["Hash"] != revision or not downloaded["Sum"].startswith("h1:"):
        raise ValueError("SDK revision/checksum mismatch")
    version = downloaded["Version"]
    # Read the test and independent verifier from the resolved release-form module, not the worktree.
    source = Path(downloaded["Dir"]) / "apps" / "confidential"
    shutil.copyfile(source / "confidential_mldsa_test.go", app / "consumer_test.go")
    (app / "testdata").mkdir()
    shutil.copyfile(source / "testdata" / "verify_mldsa.cjs", app / "testdata" / "verify_mldsa.cjs")
    go("mod", "edit", "-require", SDK + "@" + version)
    go("mod", "tidy")
    selected = json.loads(go("list", "-m", "-json", SDK))
    if "Replace" in selected or selected["Version"] != version or selected["Sum"] != downloaded["Sum"]:
        raise ValueError("consumer did not select the pinned module")
    go("mod", "verify")
    binary = app / ("suite.exe" if os.name == "nt" else "suite")
    go("test", "-mod=readonly", "-c", "-o", binary)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    proc = subprocess.run(["go", "tool", "test2json", "-t", binary, "-test.v=test2json", "-test.run=^" + TEST + "$"],
                          cwd=app, env=env, stdout=subprocess.PIPE, text=True)
    events = [json.loads(line) for line in proc.stdout.splitlines()]
    passed = {e["Test"] for e in events if e["Action"] == "pass" and "Test" in e}
    bad = [e.get("Test", "suite") for e in events if e["Action"] in ("skip", "fail")]
    flows = ["seed_client_credentials", "opaque_authorization_code_refresh", "opaque_on_behalf_of"]
    required = {f"{TEST}/ML-DSA-{size}/{flow}" for size in (44, 65, 87) for flow in flows}
    if proc.returncode or bad or not required <= passed:
        raise RuntimeError(f"consumer tests failed/skipped: {bad}; missing {sorted(required - passed)}")
    leaves = sum(not any(other.startswith(t + "/") for other in passed) for t in passed)
    evidence = {"sdk": SDK, "revision": revision, "version": version, "module_checksum": selected["Sum"],
                "go": go("version"), "consumer_binary_sha256": digest, "passed_leaf_cases": leaves,
                "flow_groups": len(required), "grants_per_parameter_set": 4, "skipped": 0}
    summary = json.dumps(evidence, indent=2)
    (work / "evidence.json").write_text(summary + "\n", encoding="utf-8")
    print(summary)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
            file.write("### Standalone ML-DSA public consumer\n```json\n" + summary + "\n```\n")


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]).resolve())
