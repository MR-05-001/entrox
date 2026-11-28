"""Check Entrox raw-output behavior on a POSIX pseudo-terminal (T-04)."""

import argparse
import os
import subprocess
from pathlib import Path


def run_on_terminal(binary, arguments, data):
    import pty
    import tty

    master, slave = pty.openpty()
    try:
        tty.setraw(slave)  # Compare bytes without terminal output processing.
        result = subprocess.run(
            [str(binary), *arguments],
            input=data,
            stdout=slave,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
        # macOS can discard unread output when the last slave closes. The
        # child has exited and these fixtures fit in the PTY buffer, so drain
        # the queued bytes without waiting for EOF from our still-open slave.
        os.set_blocking(master, False)
        output = bytearray()
        while True:
            try:
                chunk = os.read(master, 4096)
            except BlockingIOError:
                break
            if not chunk:
                break
            output.extend(chunk)
        return result.returncode, bytes(output), result.stderr
    finally:
        os.close(slave)
        os.close(master)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if os.name != "posix":
        parser.error("this harness requires a POSIX pseudo-terminal; see check_tty.ps1")
    binary = args.binary.resolve(strict=True)
    guard_message = b"entrox: refusing raw output to a terminal; use --output or --force\n"

    blocked = run_on_terminal(binary, ["decode", "-a", "hex"], b"00ff4142")
    require(blocked == (1, b"", guard_message), f"raw decode not blocked: {blocked!r}")
    blocked_text = run_on_terminal(binary, ["encode", "-a", "utf8"], b"\x1b[31mA")
    require(blocked_text == (1, b"", guard_message), f"raw text not blocked: {blocked_text!r}")

    forced = run_on_terminal(binary, ["decode", "-a", "hex", "--force"], b"00ff4142")
    require(forced == (0, b"\0\xffAB", b""), f"forced raw decode failed: {forced!r}")
    literal = run_on_terminal(binary, ["encode", "-a", "hex"], b"\0\xffAB")
    require(literal == (0, b"00ff4142", b""), f"safe text blocked: {literal!r}")

    redirected = subprocess.run(
        [str(binary), "decode", "-a", "hex"],
        input=b"00ff4142",
        capture_output=True,
        timeout=10,
        check=False,
    )
    require(
        (redirected.returncode, redirected.stdout, redirected.stderr) == (0, b"\0\xffAB", b""),
        f"pipe did not preserve bytes: {redirected!r}",
    )

    help_result = subprocess.run(
        ["\x1b[31mrenamed-entrox", "--help"],
        executable=str(binary),
        capture_output=True,
        timeout=10,
        check=False,
    )
    require(
        help_result.returncode == 0
        and b"Usage: entrox " in help_result.stdout
        and b"\x1b" not in help_result.stdout + help_result.stderr,
        f"help used an unsafe program name: {help_result!r}",
    )
    print("Entrox POSIX terminal checks passed")


if __name__ == "__main__":
    main()
