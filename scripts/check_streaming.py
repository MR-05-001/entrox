"""Check a release build on a 1 GiB inflated stream (T-03)."""

import argparse
import base64
import gzip
import hashlib
import subprocess
import sys
import tempfile
import time
from pathlib import Path


INFLATED_BYTES = 1024**3
RSS_LIMIT_BYTES = 16 * 1024**2
TIMEOUT_SECONDS = 120


def make_fixture(directory):
    compressed = directory / "zeros.gz"
    encoded = directory / "zeros.b64"
    digest = hashlib.sha256()
    zeros = bytes(1024**2)
    with compressed.open("wb") as raw:
        with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as stream:
            for _ in range(INFLATED_BYTES // len(zeros)):
                stream.write(zeros)
                digest.update(zeros)
    # Keep chunk boundaries aligned to Base64 quanta so only the last can pad.
    with compressed.open("rb") as source, encoded.open("wb") as destination:
        while chunk := source.read(3 * 65536):
            destination.write(base64.b64encode(chunk))
    return encoded, digest.hexdigest()


def run_linux(command, directory):
    rss = directory / "max-rss-kib.txt"
    result = subprocess.run(
        ["/usr/bin/time", "-q", "-f", "%M", "-o", str(rss), "--", *command],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=TIMEOUT_SECONDS,
        check=False,
    )
    peak = int(rss.read_text(encoding="ascii").strip()) * 1024 if result.returncode == 0 else 0
    return result, peak, "peak RSS"


def windows_peak_working_set(process):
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

    query_information, vm_read = 0x0400, 0x0010
    handle = kernel.OpenProcess(query_information | vm_read, False, process.pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())

    peak = 0
    deadline = time.monotonic() + TIMEOUT_SECONDS
    try:
        while True:
            counters = Counters()
            counters.cb = ctypes.sizeof(counters)
            if memory_info(handle, ctypes.byref(counters), counters.cb):
                peak = max(peak, counters.PeakWorkingSetSize)
            else:
                error = ctypes.get_last_error()
                if process.poll() is None:
                    raise ctypes.WinError(error)
            if process.poll() is not None:
                break
            if time.monotonic() >= deadline:
                raise TimeoutError("Entrox streaming benchmark timed out")
            time.sleep(0.01)
    finally:
        kernel.CloseHandle(handle)
    return peak


def run_windows(command, directory):
    stdout = directory / "stdout"
    stderr = directory / "stderr"
    with stdout.open("wb") as out, stderr.open("wb") as err:
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err) as process:
            try:
                peak = windows_peak_working_set(process)
            finally:
                if process.poll() is None:
                    process.kill()
    result = subprocess.CompletedProcess(
        command, process.returncode, stdout.read_bytes(), stderr.read_bytes()
    )
    return result, peak, "observed peak working set"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="path to a release build of entrox")
    args = parser.parse_args()
    if sys.platform not in ("linux", "win32"):
        parser.error("this benchmark requires Linux with GNU time or native Windows")
    binary = args.binary.resolve(strict=True)

    with tempfile.TemporaryDirectory(prefix="entrox-streaming-") as temp:
        directory = Path(temp)
        encoded, expected = make_fixture(directory)
        command = [
            str(binary), "pipe", "b64:decode | gunzip | sha256",
            "--max-expanded-bytes", str(INFLATED_BYTES), "-i", str(encoded),
        ]
        run = run_linux if sys.platform == "linux" else run_windows
        start = time.monotonic()
        result, peak, metric = run(command, directory)
        if result.returncode != 0 or result.stderr:
            raise RuntimeError(f"Entrox exited {result.returncode}: {result.stderr!r}")
        if result.stdout != expected.encode("ascii") + b"\n":
            raise RuntimeError(f"digest mismatch: expected {expected}, got {result.stdout!r}")
        if peak <= 0:
            raise RuntimeError(f"did not measure {metric}")
        print(f"SHA-256: {expected}")
        print(f"1 GiB inflated from {encoded.stat().st_size} Base64 bytes in {time.monotonic() - start:.2f} s")
        print(f"Entrox {metric}: {peak / 1024**2:.2f} MiB")
        if sys.platform == "linux" and peak > RSS_LIMIT_BYTES:
            raise RuntimeError("Entrox peak RSS exceeded the 16 MiB Linux gate")


if __name__ == "__main__":
    main()
