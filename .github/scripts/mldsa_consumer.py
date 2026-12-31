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
from zipfile import ZipFile

SDK = "github.com/AzureAD/microsoft-authentication-library-for-go"
TEST = "TestMLDSACertificateAssertion"


def run(*args, cwd, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True).strip()


def consumer_env(revision, work):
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
    return env


def resolve(go, name, revision):
    mod = json.loads(go("mod", "download", "-json", name + "@" + revision))
    if mod["Origin"]["Hash"] != revision or not mod["Sum"].startswith("h1:"):
        raise ValueError(f"{name} revision/checksum mismatch")
    go("mod", "edit", "-require", name + "@" + mod["Version"])
    return mod


def consume_bundle(go, app, env, revision, modules):
    work = app.parent
    builder = Path(modules[1]["Dir"]) / "tools" / "validation_bundle.py"
    run(sys.executable, builder, revision, env["MSAL_TEST_SYMCRYPT_ARCHIVE"], cwd=app, env=env)
    bundle = app / "validation-only.zip"
    bundle_hash = hashlib.sha256(bundle.read_bytes()).hexdigest()
    stage = work / "bundle"
    with ZipFile(bundle) as archive:  # locally generated from verified, allowlisted inputs
        archive.extractall(stage)
    bundle.unlink()
    manifest = json.loads((stage / "manifest.json").read_text())
    for name, digest in manifest["sha256"].items():
        if hashlib.sha256((stage / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"bundle payload mismatch: {name}")
    fields = ("Path", "Version", "Sum", "GoModSum")
    if manifest["revision"] != revision or manifest["modules"] != [{k: m[k] for k in fields} for m in modules]:
        raise ValueError("bundle module provenance mismatch")
    # Resolve BOTH modules in a fresh cache from only the staged package.
    public_proxy = go("env", "GOPROXY")
    if manifest["platform"] != go("env", "GOOS") + "/" + go("env", "GOARCH"):
        raise ValueError("bundle does not match consumer platform")
    cflags = "-fms-extensions " if os.name == "nt" else ""
    env.update(GOMODCACHE=str(work / "bundle-cache"), GONOPROXY="none", GOVCS="*:off",
               GOPROXY=(stage / "proxy").as_uri(), CGO_CFLAGS=cflags + f'"-I{stage / "native/inc"}"',
               MSAL_TEST_SYMCRYPT_DLL=str(stage / manifest["library"]))
    for i, orig in enumerate(modules):
        staged = json.loads(go("mod", "download", "-json", orig["Path"] + "@" + orig["Version"]))
        if any(staged[k] != orig[k] for k in fields):
            raise ValueError("bundled module checksum differs from source module")
        modules[i] = staged
    env["GOPROXY"] = public_proxy
    companion = modules[1]
    shutil.copyfile(Path(companion["Dir"]) / "testdata" / "consumer_test.go", app / "symcrypt_test.go")
    return {"companion_version": companion["Version"], "companion_checksum": companion["Sum"],
            "validation_bundle_sha256": bundle_hash, "upstream_archive_sha256": manifest["upstream_sha256"],
            "library_sha256": manifest["library_sha256"], "platform": manifest["platform"], "x5c": [False, True]}


def build_suite(go, app, modules, symcrypt):
    # Read the test and independent verifier from the resolved release-form module, not the worktree.
    source = Path(modules[0]["Dir"]) / "apps" / "confidential"
    shutil.copyfile(source / "confidential_mldsa_test.go", app / "consumer_test.go")
    (app / "testdata").mkdir()
    shutil.copyfile(source / "testdata" / "verify_mldsa.cjs", app / "testdata" / "verify_mldsa.cjs")
    go("mod", "tidy")
    for mod in modules:
        selected = json.loads(go("list", "-m", "-json", mod["Path"]))
        if "Replace" in selected or any(selected[k] != mod[k] for k in ("Version", "Sum")):
            raise ValueError(f"consumer did not select pinned {mod['Path']}")
    go("mod", "verify")
    binary = app / ("suite.exe" if os.name == "nt" else "suite")
    flags = ["-race"] if symcrypt else []
    go("test", "-mod=readonly", *flags, "-c", "-o", binary)
    return binary


def execute_suite(binary, app, env, symcrypt):
    test = "TestSymCryptCertificateAssertion" if symcrypt else TEST
    test_env = env.copy()
    if symcrypt:
        # A bad same-name file in the executable/current directory must be ignored.
        (app / Path(env["MSAL_TEST_SYMCRYPT_DLL"]).name).write_bytes(b"not the provider")
        # Neither the compiler, headers nor the provider directory are on runtime PATH.
        test_env["PATH"] = str(Path(os.environ["SystemRoot"]) / "System32") if os.name == "nt" else "/usr/bin:/bin"
        if os.name != "nt":
            test_env["LD_LIBRARY_PATH"] = str(app)  # decoy, never used to resolve the module
        for key in ("CC", "CGO_CFLAGS", "CGO_LDFLAGS"):
            test_env.pop(key, None)
    proc = subprocess.run([shutil.which("go"), "tool", "test2json", "-t", binary, "-test.v=test2json", "-test.run=^" + test + "$"],
                          cwd=app, env=test_env, stdout=subprocess.PIPE, text=True)
    events = [json.loads(line) for line in proc.stdout.splitlines()]
    return check_events(proc.returncode, events, test, symcrypt)


def check_events(status, events, test, symcrypt):
    passed = {e["Test"] for e in events if e["Action"] == "pass" and "Test" in e}
    bad = [e.get("Test", "suite") for e in events if e["Action"] in ("skip", "fail")]
    flows = ["seed_client_credentials", "opaque_authorization_code_refresh", "opaque_on_behalf_of"]
    required = {f"{TEST}/ML-DSA-{size}/{flow}" for size in (44, 65, 87) for flow in flows}
    if symcrypt:
        required = {f"{test}/ML-DSA-{size}/x5c_{chain}/{flow}" for size in (44, 65, 87)
                    for chain in ("true", "false") for flow in ("client_credentials", "authorization_code_refresh", "on_behalf_of")}
    expected = required.copy()
    if symcrypt:
        expected.update(f"{test}/ML-DSA-{size}/{case}" for size in (44, 65, 87)
                        for case in ("native_loader_boundary", "invalid_assets", "invalid_credentials"))
    if status or bad or not expected <= passed:
        for event in events:
            if event["Action"] == "output":
                print(event["Output"], end="", file=sys.stderr)
        raise RuntimeError(f"consumer tests failed/skipped: {bad}; missing {sorted(expected - passed)}")
    leaves = sum(not any(other.startswith(t + "/") for other in passed) for t in passed)
    return {"passed_leaf_cases": leaves, "flow_groups": len(required), "grants_per_parameter_set": 4,
            "failed": 0, "skipped": 0}


def main(revision, work, symcrypt=False):
    env = consumer_env(revision, work)
    app = work / "consumer"
    app.mkdir()

    def go(*args):
        return run("go", *args, cwd=app, env=env)

    go("mod", "init", "example.invalid/mldsa-consumer")
    modules = [resolve(go, SDK, revision)]
    evidence = {"sdk": SDK, "revision": revision, "version": modules[0]["Version"],
                "module_checksum": modules[0]["Sum"], "go": go("version")}
    if symcrypt:
        modules.append(resolve(go, SDK + "/symcrypt", revision))
        evidence.update(consume_bundle(go, app, env, revision, modules))
    binary = build_suite(go, app, modules, symcrypt)
    evidence["consumer_binary_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
    evidence.update(execute_suite(binary, app, env, symcrypt))
    if symcrypt:
        shutil.rmtree(work / "bundle")
    summary = json.dumps(evidence, indent=2)
    (work / "evidence.json").write_text(summary + "\n", encoding="utf-8")
    print(summary)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
            file.write("### Standalone ML-DSA public consumer\n```json\n" + summary + "\n```\n")


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4) or (len(sys.argv) == 4 and sys.argv[3] != "--symcrypt"):
        sys.exit("usage: mldsa_consumer.py REVISION WORK [--symcrypt]")
    main(sys.argv[1], Path(sys.argv[2]).resolve(), sys.argv[3:] == ["--symcrypt"])
