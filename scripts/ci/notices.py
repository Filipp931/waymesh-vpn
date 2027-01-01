"""Collect notices from the exact Cargo build graph and installed Rust toolchain."""

import json
import subprocess
import sys
from pathlib import Path


def run(*args):
    return subprocess.check_output(args, encoding="utf-8").strip()


def licenses(crate, roots):
    files = sorted(
        p for p in crate.iterdir()
        if p.is_file() and p.name.lower().startswith(
            ("license", "licence", "notice", "copying", "copyright")
        )
    )
    if files:
        return [p.read_text(encoding="utf-8") for p in files]
    # Some published crates omit their workspace's license file.
    if crate.name == "shadowsocks-service-1.25.0":
        files = [roots["shadowsocks-1.25.0"] / "LICENSE"]
    elif crate.name == "jni-sys-macros-0.4.1":
        files = [roots["jni-sys-0.4.1"] / "LICENSE-APACHE"]
    elif crate.name == "tun-0.8.17":
        header = (crate / "src/lib.rs").read_text(encoding="utf-8").split("\n\n")[0]
        if "PUBLIC LICENSE" not in header:
            raise ValueError("Unexpected tun license header")
        return [header]
    elif crate.name in {
        "delegate-0.13.5", "etherparse-0.21.2", "pageant-0.2.5", "russh-0.67.1",
        "russh-cryptovec-0.66.2", "russh-util-0.66.0",
    }:
        files = [roots["serde-1.0.230"] / "LICENSE-APACHE"]
    else:
        raise ValueError(f"Review missing license for {crate.name}")
    return [p.read_text(encoding="utf-8") for p in files]


def collect(package, target, out):
    tree = run("cargo", "tree", "--frozen", "--color", "never", "--target", target,
               "-p", package, "--edges", "normal,build", "--prefix", "none", "--format", "{p}")
    selected = {tuple(line.split()[:2]) for line in tree.splitlines()}
    data = json.loads(run("cargo", "metadata", "--frozen", "--format-version", "1",
                          "--filter-platform", target))
    roots = {}
    packages = {}
    for p in data["packages"]:
        name, version = p["name"], p["version"]
        key = name, "v" + version
        if key in selected:
            selected.remove(key)
            if p["source"]:
                ident = f"{name}-{version}"
                roots[ident] = Path(p["manifest_path"]).parent
                packages[ident] = p
    if selected or not roots:
        raise ValueError(f"Incomplete dependency metadata for {package}: {selected}")
    notes = [f"{package} ({target})\nThird-party packages, including build tools.\n"
             "Source links point to the exact, unmodified crates used in this build.\n"]
    texts = {}
    for ident, root in sorted(roots.items()):
        p = packages[ident]
        if not p["license"] or "GPL" in p["license"]:
            raise ValueError(f"Review license for {ident}")
        source = f"https://crates.io/api/v1/crates/{p['name']}/{p['version']}/download"
        refs = [str(texts.setdefault(text, len(texts) + 1)) for text in licenses(root, roots)]
        notes.append(f"{ident} | {p['license']} | texts {', '.join(refs)}\n{source}")
    for text, number in texts.items():
        notes.append(f"\n--- Text {number} ---\n{text}")
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{package}-licenses.txt").write_text("\n".join(notes), encoding="utf-8")
    rust = Path(run("rustc", "--print", "sysroot")) / "share/doc/rust/COPYRIGHT-library.html"
    (out / f"{package}-rust.html").write_bytes(rust.read_bytes())


if __name__ == "__main__":
    collect(sys.argv[1], sys.argv[2], Path(sys.argv[3]))
