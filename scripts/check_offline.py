"""Trace the Entrox CLI in an isolated Linux network namespace (T-32)."""

import argparse
import base64
import gzip
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def require_loopback_only():
    interfaces = {
        line.split(":", 1)[0].strip()
        for line in Path("/proc/self/net/dev").read_text(encoding="ascii").splitlines()
        if ":" in line
    }
    require(interfaces == {"lo"}, f"expected a loopback-only namespace, found {interfaces!r}")


def trace_cli(
    binary,
    directory,
    arguments,
    data=b"",
    env_overrides=None,
    expected_stderr_substring=None,
):
    trace = directory / "network.trace"
    env = os.environ.copy()
    if env_overrides:
        env.update(env_overrides)
    result = subprocess.run(
        [
            "strace", "-f", "-qq", "-e", "trace=%network", "-e", "signal=none",
            "-o", str(trace), "--", str(binary), *arguments,
        ],
        cwd=directory,
        input=data,
        env=env,
        capture_output=True,
        timeout=30,
        check=False,
    )
    require(result.returncode == 0, f"{arguments!r} failed: {result.stderr!r}")
    events = trace.read_bytes()
    require(not events.strip(), f"{arguments!r} attempted network syscalls: {events!r}")
    if expected_stderr_substring is None:
        require(not result.stderr, f"unexpected stderr for {arguments!r}: {result.stderr!r}")
    else:
        stderr_text = result.stderr.decode("utf-8", errors="replace")
        require(
            expected_stderr_substring in stderr_text,
            f"missing expected stderr {expected_stderr_substring!r} for {arguments!r}: {stderr_text!r}",
        )
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("this harness requires Linux and strace")
    binary = args.binary.resolve(strict=True)
    require_loopback_only()

    data = b"abc"
    digest = hashlib.sha256(data).hexdigest()
    digest_line = digest.encode("ascii") + b"\n"
    b64 = base64.b64encode(data)
    layered = base64.b64encode(gzip.compress(data, mtime=0))
    with tempfile.TemporaryDirectory(prefix="entrox-offline-") as temp:
        directory = Path(temp)
        require(b"sha256\t" in trace_cli(binary, directory, ["list"]), "missing list entry")
        require(
            trace_cli(binary, directory, ["explain", "sha256"]).startswith(b"sha256 (hash):"),
            "unexpected explain output",
        )
        for arguments, payload, expected in [
            (["hash"], data, digest_line),
            (["verify", "--expected", digest], data, b""),
            (["encode", "-a", "base64"], data, b64),
            (["decode", "-a", "base64"], b64, data),
            (["pipe", "b64:decode | gunzip | sha256"], layered, digest_line),
        ]:
            output = trace_cli(binary, directory, arguments, payload)
            require(output == expected, f"unexpected {arguments!r} output: {output!r}")
        compressed = trace_cli(binary, directory, ["compress", "-a", "gzip"], data)
        require(gzip.decompress(compressed) == data, "invalid gzip output")
        recovered = trace_cli(binary, directory, ["decompress", "-a", "gzip"], compressed)
        require(recovered == data, "unexpected gzip decompression output")

        age_id = directory / "age.key"
        trace_cli(binary, directory, ["keygen", "-a", "age", "-o", str(age_id)])
        pub_lines = [
            line.removeprefix("# public key: ").strip()
            for line in age_id.read_text(encoding="ascii").splitlines()
            if line.startswith("# public key: ")
        ]
        require(len(pub_lines) == 1 and pub_lines[0].startswith("age1"), "invalid age keygen output")
        age_ct = directory / "msg.age"
        trace_cli(binary, directory, ["encrypt", "--pubkey", pub_lines[0], "-o", str(age_ct)], data)
        age_pt = trace_cli(binary, directory, ["decrypt", "--key-file", str(age_id), "-i", str(age_ct)])
        require(age_pt == data, f"unexpected age recipient decrypt output: {age_pt!r}")

        age_pass_ct = directory / "pass.age"
        pass_env = {"ENTROX_OFFLINE_PASS": "offline-test-passphrase"}
        trace_cli(
            binary,
            directory,
            ["encrypt", "--envelope", "age", "--key-env", "ENTROX_OFFLINE_PASS", "-o", str(age_pass_ct)],
            data,
            env_overrides=pass_env,
        )
        age_pass_pt = trace_cli(
            binary,
            directory,
            ["decrypt", "--envelope", "age", "--key-env", "ENTROX_OFFLINE_PASS", "-i", str(age_pass_ct)],
            env_overrides=pass_env,
        )
        require(age_pass_pt == data, f"unexpected age passphrase decrypt output: {age_pass_pt!r}")

        raw_key = directory / "entx.key"
        trace_cli(binary, directory, ["keygen", "-a", "raw", "-o", str(raw_key)])
        entx_ct = directory / "msg.entx"
        trace_cli(
            binary,
            directory,
            ["encrypt", "--envelope", "entx", "--kdf", "raw", "--key-file", str(raw_key), "-o", str(entx_ct)],
            data,
            expected_stderr_substring="experimental opt-in format",
        )
        entx_pt = trace_cli(
            binary,
            directory,
            ["decrypt", "--envelope", "entx", "--key-file", str(raw_key), "-i", str(entx_ct)],
        )
        require(entx_pt == data, f"unexpected entx decrypt output: {entx_pt!r}")

        fernet_key = directory / "fernet.key"
        trace_cli(binary, directory, ["keygen", "-a", "fernet", "-o", str(fernet_key)])
        fernet_token = trace_cli(
            binary, directory, ["encrypt", "--envelope", "fernet", "--key-file", str(fernet_key)], data,
        )
        fernet_pt = trace_cli(
            binary, directory, ["decrypt", "--envelope", "fernet", "--key-file", str(fernet_key)], fernet_token,
        )
        require(fernet_pt == data, "unexpected Fernet round trip output")
        inspect = json.loads(trace_cli(binary, directory, ["inspect", "--json"], fernet_token))
        require(inspect["fernet"]["version"] == 0x80, "missing Fernet inspection metadata")
        doctor = json.loads(trace_cli(binary, directory, ["doctor", "--json"]))
        require(doctor["command"] == "doctor", "unexpected doctor output")
        bench = json.loads(trace_cli(binary, directory, ["bench", "--bytes", "1024", "--json"]))
        require(bench["payload_bytes"] == 1024, "unexpected bench output")

        auto_plain = (
            b"Security teams inspect unknown network captures and configuration payloads "
            b"every morning to verify decoded fields."
        )
        auto_layered = base64.b64encode(gzip.compress(auto_plain, mtime=0))
        analyze_out = trace_cli(binary, directory, ["analyze", "--json"], auto_layered)
        require(b'"schema_version": 1' in analyze_out, "unexpected analyze --json output")
        auto_out = trace_cli(binary, directory, ["auto", "-q"], auto_layered)
        require(auto_out == auto_plain, f"unexpected auto -q output: {auto_out!r}")
        scan = json.loads(trace_cli(
            binary, directory, ["auto", "--scan", "--json", "--timeout", "0"],
            b"INFO flag{offline_validation_sample}\n",
        ))
        require(any(f["kind"] == "ctf_flag" for f in scan["scan"]["findings"]), "missing scan finding")
        manual_out = trace_cli(binary, directory, ["manual", "--no-pager", "auto"])
        require(b"ENTROX-AUTO(1)" in manual_out, "unexpected manual auto output")

    print("Entrox Linux offline-runtime checks passed with zero traced network syscalls")


if __name__ == "__main__":
    main()
