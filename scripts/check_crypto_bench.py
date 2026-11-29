"""Benchmark default ENTX Argon2id and raw-key streaming memory budgets (§6.5 / §14)."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path


RAW_RSS_LIMIT_BYTES = 8 * 1024**2
ARGON2_RSS_LIMIT_BYTES = 100 * 1024**2
TIMEOUT_SECONDS = 180


def run_linux_single(command, directory, env_overrides=None):
    rss = directory / "max-rss-kib.txt"
    env = os.environ.copy()
    if env_overrides:
        env.update(env_overrides)
    result = subprocess.run(
        ["/usr/bin/time", "-q", "-f", "%M", "-o", str(rss), "--", *command],
        stdin=subprocess.DEVNULL,
        env=env,
        capture_output=True,
        timeout=TIMEOUT_SECONDS,
        check=False,
    )
    peak = int(rss.read_text(encoding="ascii").strip()) * 1024 if result.returncode == 0 else 0
    return result, peak, "peak RSS"


def open_windows_process_api():
    import ctypes
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    memory_info = ctypes.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
    memory_info.argtypes = (wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD)
    memory_info.restype = wintypes.BOOL
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    return ctypes, Counters, kernel, memory_info


def poll_windows_peaks(processes, deadline=None):
    ctypes, Counters, kernel, memory_info = open_windows_process_api()
    query_information, vm_read = 0x0400, 0x0010
    handles = []
    for proc in processes:
        handle = kernel.OpenProcess(query_information | vm_read, False, proc.pid)
        if not handle:
            for prev in handles:
                kernel.CloseHandle(prev)
            raise ctypes.WinError(ctypes.get_last_error())
        handles.append(handle)

    peaks = [0] * len(processes)
    if deadline is None:
        deadline = time.monotonic() + TIMEOUT_SECONDS
    try:
        while True:
            all_done = True
            for i, (proc, handle) in enumerate(zip(processes, handles)):
                counters = Counters()
                counters.cb = ctypes.sizeof(counters)
                if memory_info(handle, ctypes.byref(counters), counters.cb):
                    peaks[i] = max(peaks[i], counters.PeakWorkingSetSize)
                if proc.poll() is None:
                    all_done = False
            if all_done:
                break
            if time.monotonic() >= deadline:
                raise TimeoutError("Entrox crypto benchmark timed out")
            time.sleep(0.01)
    finally:
        for handle in handles:
            kernel.CloseHandle(handle)
    return peaks


def run_windows_single(command, directory, env_overrides=None):
    stdout = directory / "stdout"
    stderr = directory / "stderr"
    env = os.environ.copy()
    if env_overrides:
        env.update(env_overrides)
    with stdout.open("wb") as out, stderr.open("wb") as err:
        with subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            env=env,
        ) as process:
            try:
                [peak] = poll_windows_peaks([process])
            finally:
                if process.poll() is None:
                    process.kill()
    result = subprocess.CompletedProcess(
        command, process.returncode, stdout.read_bytes(), stderr.read_bytes()
    )
    return result, peak, "observed peak working set"


def run_raw_streaming_pipe(binary, raw_key, directory, size_mib):
    total_bytes = size_mib * 1024 * 1024
    block = b"EntroxRawStream!" * (64 * 1024)  # 1 MiB repeating block
    expected = hashlib.sha256()
    for _ in range(size_mib):
        expected.update(block)
    expected_digest = expected.hexdigest()

    enc_cmd = [
        str(binary),
        "encrypt",
        "--envelope",
        "entx",
        "--kdf",
        "raw",
        "--key-file",
        str(raw_key),
        "-i",
        "-",
        "-o",
        "-",
    ]
    dec_cmd = [
        str(binary),
        "decrypt",
        "--envelope",
        "entx",
        "--allow-partial-output",
        "--key-file",
        str(raw_key),
        "-i",
        "-",
        "-o",
        "-",
    ]

    rss_enc = directory / "pipe-enc-rss.txt"
    rss_dec = directory / "pipe-dec-rss.txt"
    if sys.platform == "linux":
        enc_cmd = ["/usr/bin/time", "-q", "-f", "%M", "-o", str(rss_enc), "--", *enc_cmd]
        dec_cmd = ["/usr/bin/time", "-q", "-f", "%M", "-o", str(rss_dec), "--", *dec_cmd]

    err_enc_path = directory / "pipe-enc.stderr"
    err_dec_path = directory / "pipe-dec.stderr"
    start = time.monotonic()
    deadline = start + TIMEOUT_SECONDS
    use_process_groups = sys.platform != "win32"
    with err_enc_path.open("wb") as err_enc, err_dec_path.open("wb") as err_dec:
        with subprocess.Popen(
            enc_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=err_enc,
            start_new_session=use_process_groups,
        ) as p_enc, subprocess.Popen(
            dec_cmd,
            stdin=p_enc.stdout,
            stdout=subprocess.PIPE,
            stderr=err_dec,
            start_new_session=use_process_groups,
        ) as p_dec:
            p_enc.stdout.close()

            def feed_input():
                try:
                    for _ in range(size_mib):
                        p_enc.stdin.write(block)
                finally:
                    p_enc.stdin.close()

            def read_and_hash():
                actual = hashlib.sha256()
                total = 0
                try:
                    while chunk := p_dec.stdout.read(1024 * 1024):
                        actual.update(chunk)
                        total += len(chunk)
                finally:
                    p_dec.stdout.close()
                return total, actual.hexdigest()

            with ThreadPoolExecutor(max_workers=2) as pool:
                try:
                    fut_feed = pool.submit(feed_input)
                    fut_read = pool.submit(read_and_hash)
                    if sys.platform == "win32":
                        peaks = poll_windows_peaks([p_enc, p_dec], deadline)
                        metric = "observed peak working set"
                    else:
                        p_enc.wait(timeout=max(0, deadline - time.monotonic()))
                        p_dec.wait(timeout=max(0, deadline - time.monotonic()))
                        peaks = [0, 0]
                        metric = "peak RSS"
                    fut_feed.result(timeout=max(0, deadline - time.monotonic()))
                    actual_bytes, actual_digest = fut_read.result(
                        timeout=max(0, deadline - time.monotonic())
                    )
                except BaseException:
                    # Stop time(1) and the CLI it wraps before waiting for the pipe workers.
                    for p in (p_enc, p_dec):
                        if use_process_groups:
                            try:
                                os.killpg(p.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                        elif p.poll() is None:
                            p.kill()
                    raise

    elapsed = time.monotonic() - start
    if p_enc.returncode != 0:
        raise RuntimeError(f"Pipe encrypt failed ({p_enc.returncode}): {err_enc_path.read_bytes()!r}")
    if p_dec.returncode != 0:
        raise RuntimeError(f"Pipe decrypt failed ({p_dec.returncode}): {err_dec_path.read_bytes()!r}")
    if actual_bytes != total_bytes or actual_digest != expected_digest:
        raise RuntimeError(
            f"Pipe stream digest/length mismatch: got {actual_bytes} bytes ({actual_digest}), expected {total_bytes} ({expected_digest})"
        )

    if sys.platform == "linux":
        peaks = [
            int(rss_enc.read_text(encoding="ascii").strip()) * 1024,
            int(rss_dec.read_text(encoding="ascii").strip()) * 1024,
        ]
    if min(peaks) <= 0:
        raise RuntimeError(f"did not measure {metric} for raw streaming pipeline")
    return elapsed, peaks[0], peaks[1], metric


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="path to a release build of entrox")
    parser.add_argument(
        "--raw-mib",
        type=int,
        default=1024,
        help="payload size in MiB for ENTX raw-key streaming pipe check (default: 1024)",
    )
    parser.add_argument(
        "--file-mib",
        type=int,
        default=32,
        help="payload size in MiB for named-file ENTX raw-key atomic round-trip (default: 32)",
    )
    args = parser.parse_args()
    if sys.platform not in ("linux", "win32"):
        parser.error("this benchmark requires Linux with GNU time or native Windows")
    if args.raw_mib <= 0 or args.file_mib <= 0:
        parser.error("--raw-mib and --file-mib must be positive")
    binary = args.binary.resolve(strict=True)
    run_single = run_linux_single if sys.platform == "linux" else run_windows_single

    with tempfile.TemporaryDirectory(prefix="entrox-crypto-bench-") as temp:
        directory = Path(temp)

        # 1. Default Argon2id profile (64 MiB, t=3, p=4) atomic file round-trip.
        argon_plain = directory / "argon-plain.bin"
        argon_plain.write_bytes(b"E" * (1024 * 1024))
        argon_ct = directory / "argon.entx"
        argon_out = directory / "argon-dec.bin"
        env_pass = {"ENTROX_BENCH_PASS": "bench-argon2id-passphrase"}

        start = time.monotonic()
        res_enc, peak_enc, metric = run_single(
            [
                str(binary),
                "encrypt",
                "--envelope",
                "entx",
                "--key-env",
                "ENTROX_BENCH_PASS",
                "-i",
                str(argon_plain),
                "-o",
                str(argon_ct),
            ],
            directory,
            env_overrides=env_pass,
        )
        t_enc = time.monotonic() - start
        if res_enc.returncode != 0:
            raise RuntimeError(f"Argon2id encrypt failed ({res_enc.returncode}): {res_enc.stderr!r}")

        start = time.monotonic()
        res_dec, peak_dec, _ = run_single(
            [
                str(binary),
                "decrypt",
                "--envelope",
                "entx",
                "--key-env",
                "ENTROX_BENCH_PASS",
                "-i",
                str(argon_ct),
                "-o",
                str(argon_out),
            ],
            directory,
            env_overrides=env_pass,
        )
        t_dec = time.monotonic() - start
        if res_dec.returncode != 0 or argon_out.read_bytes() != argon_plain.read_bytes():
            raise RuntimeError(f"Argon2id decrypt failed ({res_dec.returncode}): {res_dec.stderr!r}")
        if min(peak_enc, peak_dec) <= 0:
            raise RuntimeError(f"did not measure {metric} for Argon2id")

        print(
            f"ENTX Argon2id (64 MiB, t=3, p=4) encrypt: {t_enc:.2f} s, {metric} {peak_enc / 1024**2:.2f} MiB",
            flush=True,
        )
        print(
            f"ENTX Argon2id (64 MiB, t=3, p=4) decrypt: {t_dec:.2f} s, {metric} {peak_dec / 1024**2:.2f} MiB",
            flush=True,
        )
        if sys.platform == "linux" and max(peak_enc, peak_dec) > ARGON2_RSS_LIMIT_BYTES:
            raise RuntimeError("ENTX Argon2id peak RSS exceeded the 100 MiB Linux gate")

        # 2. Verified named-file ENTX raw-key atomic round-trip + 1 GiB streaming pipe.
        raw_key = directory / "raw.key"
        res_keygen = subprocess.run(
            [str(binary), "keygen", "-a", "raw", "-o", str(raw_key)],
            capture_output=True,
            timeout=15,
            check=False,
        )
        if res_keygen.returncode != 0:
            raise RuntimeError(f"keygen raw failed: {res_keygen.stderr!r}")

        file_plain = directory / "file-plain.bin"
        file_ct = directory / "file.entx"
        file_out = directory / "file-dec.bin"
        chunk_1m = b"R" * (1024 * 1024)
        with file_plain.open("wb") as f:
            for _ in range(args.file_mib):
                f.write(chunk_1m)

        start = time.monotonic()
        res_fenc, peak_fenc, _ = run_single(
            [
                str(binary),
                "encrypt",
                "--envelope",
                "entx",
                "--kdf",
                "raw",
                "--key-file",
                str(raw_key),
                "-i",
                str(file_plain),
                "-o",
                str(file_ct),
            ],
            directory,
        )
        t_fenc = time.monotonic() - start
        if res_fenc.returncode != 0:
            raise RuntimeError(f"Raw file encrypt failed ({res_fenc.returncode}): {res_fenc.stderr!r}")

        start = time.monotonic()
        res_fdec, peak_fdec, _ = run_single(
            [
                str(binary),
                "decrypt",
                "--envelope",
                "entx",
                "--key-file",
                str(raw_key),
                "-i",
                str(file_ct),
                "-o",
                str(file_out),
            ],
            directory,
        )
        t_fdec = time.monotonic() - start
        if res_fdec.returncode != 0 or file_out.stat().st_size != file_plain.stat().st_size:
            raise RuntimeError(f"Raw file decrypt failed ({res_fdec.returncode}): {res_fdec.stderr!r}")
        with file_out.open("rb") as out_f:
            while blk := out_f.read(len(chunk_1m)):
                if blk != chunk_1m[: len(blk)]:
                    raise RuntimeError("Raw file decrypt output mismatch")

        print(
            f"ENTX raw file ({args.file_mib} MiB) encrypt: {t_fenc:.2f} s, {metric} {peak_fenc / 1024**2:.2f} MiB",
            flush=True,
        )
        print(
            f"ENTX raw file ({args.file_mib} MiB) decrypt: {t_fdec:.2f} s, {metric} {peak_fdec / 1024**2:.2f} MiB",
            flush=True,
        )

        pipe_sec, peak_penc, peak_pdec, _ = run_raw_streaming_pipe(
            binary, raw_key, directory, args.raw_mib
        )
        print(
            f"ENTX raw stream ({args.raw_mib} MiB encrypt->decrypt): {pipe_sec:.2f} s, "
            f"encrypt {metric} {peak_penc / 1024**2:.2f} MiB, decrypt {metric} {peak_pdec / 1024**2:.2f} MiB",
            flush=True,
        )
        if sys.platform == "linux" and max(peak_fenc, peak_fdec, peak_penc, peak_pdec) > RAW_RSS_LIMIT_BYTES:
            raise RuntimeError("ENTX raw-key peak RSS exceeded the 8 MiB Linux gate")


if __name__ == "__main__":
    main()
