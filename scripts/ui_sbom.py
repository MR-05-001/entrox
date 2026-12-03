"""Combine npm's CycloneDX inventory with the locked Rust workspace graph."""

import json
import shutil
import subprocess
import sys
from pathlib import Path


def json_output(*command, cwd=None):
    return json.loads(subprocess.check_output(command, cwd=cwd))


def workspace_bom():
    cargo = json_output("cargo", "metadata", "--locked", "--offline", "--format-version", "1")
    bom = json_output(shutil.which("npm.cmd") or "npm", "sbom", "--package-lock-only",
                      "--sbom-format", "cyclonedx", cwd="web")
    frontend = bom["metadata"]["component"]
    bom["components"].append(frontend)
    refs = {p["id"]: f"pkg:cargo/{p['name']}@{p['version']}" for p in cargo["packages"]}
    for package in cargo["packages"]:
        ref = refs[package["id"]]
        component = {"type": "library", "bom-ref": ref, "purl": ref,
                     "name": package["name"], "version": package["version"]}
        if package["license"]:
            component["licenses"] = [{"expression": package["license"]}]
        if any("bin" in target["kind"] for target in package["targets"]):
            component["type"] = "application"
        bom["components"].append(component)
    for node in cargo["resolve"]["nodes"]:
        dependencies = {refs[dep["pkg"]] for dep in node["deps"]}
        if refs[node["id"]].startswith("pkg:cargo/entrox-ui@"):
            dependencies.add(frontend["bom-ref"])
        bom["dependencies"].append({"ref": refs[node["id"]], "dependsOn": sorted(dependencies)})
    root = "entrox-workspace"
    bom["metadata"]["component"] = {"type": "application", "name": "Entrox", "bom-ref": root}
    bom["dependencies"].append({"ref": root, "dependsOn": sorted(refs[m] for m in cargo["workspace_members"])})
    return bom


if __name__ == "__main__":
    Path(sys.argv[1]).write_text(json.dumps(workspace_bom(), indent=2) + "\n", encoding="utf-8")
