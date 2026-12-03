"""Verify the distributable UI bundle and independent CLI install (T-29)."""

import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path


def check_cli_dependencies(args, env=None):
    result = subprocess.check_output(
        ["cargo", "tree", "--locked", "--offline", "--prefix", "none", *args],
        env=env, text=True,
    )
    if any(line.split()[0] in {"axum", "tokio"} for line in result.splitlines() if line.strip()):
        raise RuntimeError("The CLI depends on the UI HTTP stack")


def check_archive():
    check_cli_dependencies(["-p", "entrox"])
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"]))
    target = Path(meta["target_directory"])
    packages = target / "package"
    names = {item["name"]: f'{item["name"]}-{item["version"]}' for item in meta["packages"]}
    package = names["entrox-ui"]
    assemble = ["cargo", "package", "--locked", "--offline", "--allow-dirty"]
    subprocess.run([*assemble, "-p", "entrox-core"], check=True)
    # Use the workspace copy of the unpublished dependency during packaging
    # so Cargo can keep the workspace lockfile. It extracts each archive for verification.
    patch_key = "patch.crates-io.entrox-core.path="
    source_core = Path(meta["workspace_root"]) / "crates" / "entrox-core"
    for name in ("entrox", "entrox-ui"):
        subprocess.run([*assemble, "-p", name, "--config",
                        patch_key + json.dumps(source_core.as_posix())], check=True)
    archive = packages / (package + ".crate")
    if archive.stat().st_size > 10 * 1024 * 1024:
        raise RuntimeError("UI crate exceeds 10 MiB")
    source = Path("crates/entrox-ui/assets.sha256").read_bytes()
    with tarfile.open(archive) as contents:
        if contents.extractfile(f"{package}/assets.sha256").read() != source:
            raise RuntimeError("Packaged manifest differs from source")
        expected = {}
        for line in source.decode("ascii").splitlines():
            digest, name = line.split("  ")
            expected[f"{package}/assets/{name}"] = digest
        bundled = {
            item.name: hashlib.sha256(contents.extractfile(item).read()).hexdigest()
            for item in contents if item.isfile() and item.name.startswith(f"{package}/assets/")
        }
        if bundled != expected:
            raise RuntimeError("Packaged assets differ from manifest")
    print(f"Verified {archive.name} ({archive.stat().st_size:,} bytes)")
    # Give T-40 an executable built explicitly from the extracted archives.
    packaged_core = packages / names["entrox-core"]
    core_patch = patch_key + json.dumps(packaged_core.as_posix())
    subprocess.run(["cargo", "build", "--locked", "--offline", "--config", core_patch,
                    "--manifest-path", str(packages / package / "Cargo.toml"),
                    "--target-dir", str(target)], check=True)
    binary = "entrox-ui.exe" if os.name == "nt" else "entrox-ui"
    shutil.copy2(target / "debug" / binary, packages / binary)
    return packages / names["entrox"], core_patch


def install_cli(scratch, packaged_cli, core_patch):
    env = os.environ.copy()
    # Where Node shares a system directory with the linker, expose the compiler
    # tools from that directory individually on a temporary search path.
    tools = scratch / "build-tools"
    tools.mkdir()
    paths = [str(tools)]
    for directory in env["PATH"].split(os.pathsep):
        if not directory:
            continue
        if any(shutil.which(name, path=directory) for name in ("node", "npm")):
            for name in ("cc", "gcc", "clang", "ld", "as", "ar", "ranlib", "sh", "bash",
                         "uname", "xcrun", "dsymutil", "strip", "env", "cargo", "rustc"):
                original = shutil.which(name, path=directory)
                if original and not (tools / Path(original).name).exists():
                    (tools / Path(original).name).symlink_to(original)
        else:
            paths.append(directory)
    env["PATH"] = os.pathsep.join(paths)
    if shutil.which("node", path=env["PATH"]) or shutil.which("npm", path=env["PATH"]):
        raise RuntimeError("Node or npm remains on the installation PATH")
    check_cli_dependencies(
        ["--config", core_patch, "--manifest-path", str(packaged_cli / "Cargo.toml")], env,
    )
    subprocess.run(
        ["cargo", "install", "--locked", "--offline", "--config", core_patch, "--path", str(packaged_cli),
         "--root", str(scratch), "--debug"],
        env=env, check=True,
    )
    binary = scratch / "bin" / ("entrox.exe" if os.name == "nt" else "entrox")
    subprocess.run([str(binary), "--version"], env=env, check=True)
    manual = subprocess.check_output([str(binary), "manual", "algorithms", "--no-pager"], env=env)
    if b"base64" not in manual:
        raise RuntimeError("The installed CLI is missing the algorithms manual")


if __name__ == "__main__":
    packaged_cli, core_patch = check_archive()
    with tempfile.TemporaryDirectory() as folder:
        install_cli(Path(folder), packaged_cli, core_patch)
