#!/usr/bin/env python3
"""Run the ten field and optional tests in a private checkout (Go 1.25+, CGO, GMP, MPFR)."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run_tests(work, env, package, *names, tags=(), **extra):
    pattern = "^(" + "|".join(names) + ")$"
    cmd = ["go", "test", "-count=1", "-v", "-run", pattern, *tags, "./" + package]
    result = subprocess.run(cmd, cwd=work, env={**env, **extra}, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout, flush=True)
    result.check_returncode()
    if "TestRealHeaderAuxInspection" in names and "tryLoadOffsetIndex: ok=true, records=371340," not in result.stdout:
        raise RuntimeError("The AuxPoW offset index was not loaded")
    if "TestMainnetHeight1HeaderAndStubValidation" in names and "ValidateBlockPayload: OK" not in result.stdout:
        raise RuntimeError("Height 1 block validation failed")
    passed = re.findall(r"^--- PASS: (\w+) ", result.stdout, re.M)
    if sorted(passed) != sorted(names) or "--- SKIP:" in result.stdout:
        raise RuntimeError("Missing or skipped test in " + package)


def main(tmp):
    # Both UPDATE tests write through runtime.Caller. Copy actual sources so
    # neither the user's testdata nor an existing chain can be overwritten.
    env = os.environ.copy()
    version = subprocess.check_output(["go", "env", "GOVERSION"], cwd=ROOT, text=True).strip()
    if re.match(r"go1\.(?:[0-9]|1[0-9]|2[0-4])(?:\.|$)", version):
        raise RuntimeError("Use Go 1.25+ for the reproducible clock, e.g. GOTOOLCHAIN=go1.26.8")
    vectors = Path(env.get("DOGEGO_CORE_TESTDATA", ROOT.parents[1] / "dogecoin/src/test/data")).resolve()
    if not (vectors / "script_tests.json").is_file():
        raise FileNotFoundError("Set DOGEGO_CORE_TESTDATA to Core's src/test/data")
    env.update(DOGEGO_CORE_TESTDATA=str(vectors), DOGEGO_FIELD_DATADIR=str(tmp / "early"),
               CGO_ENABLED="1")
    work = tmp / "core"
    files = subprocess.check_output(["git", "ls-files", "-z", "--", "."], cwd=ROOT)
    for name in files.decode().split("\0"):
        if name and (ROOT / name).is_file():
            (work / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, work / name)
    shutil.copytree(ROOT / "scripts/testdata/dip", work / "scripts/testdata/dip", dirs_exist_ok=True)
    shutil.copy2(ROOT / "rpc/mining_clock_test.go", work / "rpc")
    subprocess.run(["go", "run", "scripts/testdata/dip/prepare.go", str(tmp)], cwd=work,
                   env=env, check=True)
    run_tests(work, env, "consensus", "TestCoreScriptTestsFailureDump",
              "TestCoreMainnetFieldDiskBundledConnect", DOGEGO_SCRIPT_DUMP="1")
    run_tests(work, env, "consensus", "TestTryReadMainnetFieldAuxFromBlockFallback",
              DOGEGO_FIELD_DATADIR=str(tmp / "sparse"))
    run_tests(work, env, "store", "TestRealHeaderAuxInspection")
    run_tests(work, env, "node", "TestMainnetHeight1HeaderAndStubValidation",
              "TestWalletCatchUpRescanContinuesAfterPartialIndex")
    raccoon = env.copy()
    for lib in ("gmp", "mpfr"):
        prefix = Path("/opt/homebrew/opt") / lib
        if prefix.is_dir():
            for key, flag in (("CGO_CFLAGS", "-I" + str(prefix / "include")),
                              ("CGO_LDFLAGS", "-L" + str(prefix / "lib"))):
                raccoon[key] = (raccoon.get(key, "") + " " + flag).strip()
    raccoon["CGO_LDFLAGS"] = (raccoon.get("CGO_LDFLAGS", "") + " -lmpfr -lgmp").strip()
    run_tests(work, raccoon, "consensus", "TestVerifyPQCarrierPairRaccoonRoundTrip",
              tags=("-tags=raccoon_g",))
    run_tests(work, env, "rpc", "TestMineLegacyBlockIncludesMempoolTx")
    run_tests(work, env, "consensus", "TestUpdateMempoolParityRPCFixture",
              UPDATE_MEMPOOL_PARITY_RPC="1")
    run_tests(work, env, "consensus", "TestUpdateCoreTestdata", UPDATE_CORE_TESTDATA="1")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="dogego-field-") as directory:
        main(Path(directory))
