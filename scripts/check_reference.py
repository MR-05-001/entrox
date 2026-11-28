"""Cross-check the Entrox CLI with Python's standard-library codecs (T-02)."""

import argparse
import base64
import binascii
import html
import subprocess
import zlib
from pathlib import Path
from urllib.parse import quote_from_bytes


def transform(binary, direction, algorithm, data):
    result = subprocess.run(
        [str(binary), direction, "-a", algorithm],
        input=data,
        capture_output=True,
        timeout=10,
        check=False,
    )
    if result.returncode != 0 or result.stderr:
        raise RuntimeError(f"{direction} {algorithm} exited {result.returncode}: {result.stderr!r}")
    return result.stdout


def check_vector(binary, algorithm, data, encoded):
    actual = transform(binary, "encode", algorithm, data)
    if actual != encoded:
        raise RuntimeError(f"{algorithm} encoder differs from reference: {actual!r} != {encoded!r}")
    recovered = transform(binary, "decode", algorithm, encoded)
    if recovered != data:
        raise RuntimeError(f"{algorithm} did not decode the reference bytes: {recovered!r}")


def check_compression(binary):
    decoded_cases = encoded_cases = 0
    sample = bytes(range(256)) * 300
    for algorithm, window in [("deflate", -15), ("zlib", 15), ("gzip", 31)]:
        for data in [b"", sample]:
            actual = transform(binary, "compress", algorithm, data)
            reference = zlib.decompressobj(window)
            recovered = reference.decompress(actual) + reference.flush()
            if not reference.eof or reference.unused_data or recovered != data:
                raise RuntimeError(f"Python did not recover the complete {algorithm} payload")
            encoded_cases += 1

            for level, strategy in [
                (0, zlib.Z_DEFAULT_STRATEGY),
                (6, zlib.Z_DEFAULT_STRATEGY),
                (6, zlib.Z_FIXED),
            ]:
                source = zlib.compressobj(level=level, wbits=window, strategy=strategy)
                compressed = source.compress(data) + source.flush()
                if transform(binary, "decompress", algorithm, compressed) != data:
                    raise RuntimeError(f"Entrox did not decode the Python {algorithm} stream")
                decoded_cases += 1

    source = zlib.compressobj(wbits=9)
    narrow = source.compress(sample) + source.flush()
    if transform(binary, "decompress", "zlib", narrow) != sample:
        raise RuntimeError("Entrox did not decode the valid small-window zlib stream")
    decoded_cases += 1
    print(f"{encoded_cases} compression and {decoded_cases} decompression reference cases passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)

    cases = 0
    for data in [b"", b"foobar", b"\0\0\0\0\xff\xfb", bytes(range(256))]:
        for algorithm, expected in [
            ("ascii85", base64.a85encode(data)),
            ("base32", base64.b32encode(data)),
            ("base32hex", base64.b32hexencode(data)),
            ("base64", base64.b64encode(data)),
            ("base64url", base64.urlsafe_b64encode(data).rstrip(b"=")),
            ("binary", "".join(f"{byte:08b}" for byte in data).encode("ascii")),
            ("decimal", " ".join(str(byte) for byte in data).encode("ascii")),
            ("hex", binascii.hexlify(data)),
            ("url", quote_from_bytes(data, safe="").encode("ascii")),
        ]:
            check_vector(binary, algorithm, data, expected)
            cases += 1

    ascii_text = "ASCII\0\t\r\n\x7f".encode("ascii")
    check_vector(binary, "ascii", ascii_text, ascii_text)
    text = "\ufeff<A & \"B\" 'é' தமிழ் 🙂>\r\n\0"
    utf8 = text.encode("utf-8")
    check_vector(binary, "utf8", utf8, utf8)
    # Both apostrophe spellings are valid. The Entrox encoder uses decimal.
    escaped = html.escape(text).replace("&#x27;", "&#39;").encode("utf-8")
    check_vector(binary, "html", utf8, escaped)
    cases += 3
    for algorithm, reference in [
        ("utf16be", "utf-16-be"),
        ("utf16le", "utf-16-le"),
        ("utf32be", "utf-32-be"),
        ("utf32le", "utf-32-le"),
    ]:
        check_vector(binary, algorithm, utf8, text.encode(reference))
        cases += 1
    print(f"{cases} Python reference vectors passed in both directions")
    check_compression(binary)


if __name__ == "__main__":
    main()
