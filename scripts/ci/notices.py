"""Generate notices from frozen Cargo sources. Requires only Python, Rust and Git."""

from functools import cache
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys


# These published archives declare Apache-2.0 (possibly as a choice), but
# omit its text. Use the standard license supplied by the pinned Rust compiler.
APACHE = {
    "delegate-0.13.5", "etherparse-0.21.2", "jni-sys-macros-0.4.1", "pageant-0.2.5",
    "russh-0.67.1", "russh-cryptovec-0.66.2", "russh-util-0.66.0",
}
NESTED = {
    "aws-lc-sys": ["aws-lc/LICENSE", "aws-lc/third_party/fiat/LICENSE"],
    "regex-syntax": ["src/unicode_tables/LICENSE-UNICODE"],
    "ring": ["src/polyfill/once_cell/LICENSE-APACHE", "src/polyfill/once_cell/LICENSE-MIT",
             "third_party/fiat/LICENSE"],
    "tracing-core": ["src/spin/LICENSE"],
    "tun-rs": ["vendor/wintun-0.14.1/LICENSE.txt"],
    "wintun-bindings": ["wintun/LICENSE.txt"],
}
GIT_FILES = {
    "sail": ["LICENSE", "THIRD_PARTY_LICENSES.md"],
    "btls": ["LICENSE", "THIRD_PARTY"],
    "quinn": ["LICENSE-APACHE", "LICENSE-MIT"],
}


def run(*args):
    return subprocess.check_output(args, encoding="utf-8").strip()


def read(path, digest=None):
    raw = path.read_bytes()
    if not raw.strip() or digest and sha256(raw).hexdigest() != digest:
        raise ValueError(f"Empty or unexpected file: {path.name}")
    return raw.decode("utf-8")


@cache
def git_head(root):
    return run("git", "-C", root, "rev-parse", "HEAD")


def git_sources(p, root):
    # Cargo's repository field can refer to an unforked upstream. Use the
    # actual resolved URL and full commit instead, including for path members.
    match = re.fullmatch(
        r"git\+(https://github\.com/peakpassvpn/(sail|btls|quinn))\.git"
        r"\?rev=([0-9a-f]{40})#\3", p["source"])
    if not match or git_head(root.parent) != match[3] or root.name != p["name"]:
        raise ValueError(f"Review Git checkout for {p['name']}")
    repo = match[2]
    base = f"{match[1]}/tree/{match[3]}"
    docs = {name: read(root.parent / name) for name in GIT_FILES[repo]}
    # The Quinn members' license symlinks may be plain text on Windows.
    if repo == "btls":
        local = {"btls": "LICENSE", "btls-sys": "LICENSE-MIT"}[root.name]
        docs[f"{root.name}/{local}"] = read(root / local)
    if root.name == "quinn-btls":
        for local in ("LICENSE-APACHE", "LICENSE-MIT"):
            docs[f"{root.name}/{local}"] = read(root / local)
    if root.name == "btls-sys":
        bssl = root / "deps/boringssl"
        entry = run("git", "-C", root.parent, "ls-tree", "HEAD", "btls-sys/deps/boringssl")
        revision = git_head(bssl)
        if entry != f"160000 commit {revision}\tbtls-sys/deps/boringssl":
            raise ValueError("BoringSSL checkout does not match the btls gitlink")
        base += (f"/{root.name}\nBoringSSL (patched by btls-sys at the above revision)"
                 f"\nhttps://github.com/google/boringssl/tree/{revision}")
        for local in ("LICENSE", "third_party/fiat/LICENSE"):
            docs[f"BoringSSL/{local}"] = read(bssl / local)
    else:
        base += f"/{root.name}"
    return base, docs


def vcs_revision(root):
    return json.loads(read(root / ".cargo_vcs_info.json"))["git"]["sha1"]


def missing_license(p, root, roots, rust):
    ident = root.name
    if ident in APACHE and "Apache-2.0" in p["license"]:
        return {"Apache-2.0 (standard text from rustc)": read(rust / "licenses/Apache-2.0.txt")}
    if ident in {"tun-0.7.22", "tun-0.8.17"} and p["license"] == "WTFPL":
        header = read(root / "src/lib.rs").split("\n\n")[0]
        if "PUBLIC LICENSE" not in header or "0. You just DO" not in header:
            raise ValueError("Unexpected tun license header")
        return {"src/lib.rs": header}
    if ident == "shadowsocks-service-1.25.0":
        sibling = roots["shadowsocks-1.25.0"]
        if vcs_revision(root) == vcs_revision(sibling):
            return {f"{sibling.name}/LICENSE (same revision)": read(sibling / "LICENSE")}
    if ident == "alloc-stdlib-0.2.4":
        # Identical to the root LICENSE at the crate's published revision.
        source = f"{p['repository']}/blob/{vcs_revision(root)}/LICENSE"
        return {source: read(roots["alloc-no-stdlib-2.0.4"] / "LICENSE",
                             "c0c56f26d9c051cac4d200c34c84e7ae9aaa853e01a982a1df08b09931e518ae")}
    if ident == "asn1-rs-impl-0.2.0":
        repo = "https://github.com/rusticata/asn1-rs"
        commit = "a20e5f7319c896737ad0f2557037817b91ad854f"
        vcs = json.loads(read(root / ".cargo_vcs_info.json"))
        if (p["name"] == "asn1-rs-impl" and p["version"] == "0.2.0"
                and p["repository"] == f"{repo}.git" and p["license"] == "MIT/Apache-2.0"
                and vcs["git"]["sha1"] == commit and vcs["path_in_vcs"] == "impl"):
            # Different revisions, but both files match the workspace root at the impl commit.
            sibling = roots["asn1-rs-0.7.2"]
            return {
                f"{repo}/blob/{commit}/LICENSE-APACHE": read(sibling / "LICENSE-APACHE",
                    "a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2"),
                f"{repo}/blob/{commit}/LICENSE-MIT": read(sibling / "LICENSE-MIT",
                    "a5c61b93b6ee1d104af9920cf020ff3c7efe818e31fe562c72261847a728f513"),
            }
    if p["name"].startswith("protoc-bin-vendored") and p["version"] == "3.3.0":
        commit = "d7cc7356ead5b0efd14c415103406b2221a3f8fb"
        if vcs_revision(root) == commit and p["license"] == "MIT":
            source = f"https://github.com/stepancheg/rust-protoc-bin-vendored/blob/{commit}/LICENSE.txt"
            path = Path(__file__).parent / "licenses/protoc-bin-vendored-3.3.0.txt"
            docs = {source: read(path, "97647e63047ef75a82ee2928b335df94f45c87e08777dc033393c73294f3a57a")}
            if p["name"] != "protoc-bin-vendored":
                header = read(root / "include/google/protobuf/any.proto").split("\n\n")[0]
                if "Copyright 2008 Google" not in header or "DAMAGE." not in header:
                    raise ValueError("Unexpected Protocol Buffers header")
                docs["include/google/protobuf/any.proto"] = header
            return docs
    raise ValueError(f"Review missing license for {ident}")


def sources(p, root, roots, rust):
    if not p["license"] or "GPL" in p["license"] or p["license_file"]:
        raise ValueError(f"Review license for {root.name}")
    if p["source"].startswith("git+"):
        return git_sources(p, root)
    if p["source"] != "registry+https://github.com/rust-lang/crates.io-index":
        raise ValueError(f"Review source for {root.name}")
    source = f"https://crates.io/api/v1/crates/{p['name']}/{p['version']}/download"
    prefixes = ("license", "licence", "notice", "copying", "copyright", "unlicense")
    docs = {f.name: read(f) for f in sorted(root.iterdir())
            if f.is_file() and f.name.lower().startswith(prefixes)}
    if not docs:
        docs = missing_license(p, root, roots, rust)
    for name in NESTED.get(p["name"], ()):
        docs[name] = read(root / name)
    return source, docs


def dependencies(package, target):
    tree = run("cargo", "tree", "--frozen", "--color", "never", "--target", target,
               "-p", package, "--edges", "normal,build", "--prefix", "none", "--format", "{p}")
    selected = {tuple(line.split()[:2]) for line in tree.splitlines()}
    # Cross-target checks can include host-only build dependencies.
    host = run("rustc", "-vV").split("host: ")[1].splitlines()[0]
    packages = {}
    for platform in sorted({target, host}):
        data = json.loads(run("cargo", "metadata", "--frozen", "--format-version", "1",
                              "--filter-platform", platform))
        for p in data["packages"]:
            key = p["name"], "v" + p["version"]
            if key in selected and packages.setdefault(key, p)["id"] != p["id"]:
                raise ValueError(f"Ambiguous source for {key}")
    missing = selected - packages.keys()
    if missing or not packages:
        raise ValueError(f"Incomplete dependency metadata for {package}: {missing}")
    return {f"{p['name']}-{p['version']}": p for p in packages.values() if p["source"]}


def collect(package, target, out):
    rust = Path(run("rustc", "--print", "sysroot")) / "share/doc/rust"
    packages = dependencies(package, target)
    roots = {key: Path(p["manifest_path"]).parent for key, p in packages.items()}
    notes = [f"{package} ({target})\nThird-party packages, including build tools.\n"]
    texts = {}
    for ident, p in sorted(packages.items()):
        source, docs = sources(p, roots[ident], roots, rust)
        notes.append(f"{ident} | {p['license']}\n{source}")
        if p["authors"]:
            notes.append(f"Authors: {', '.join(p['authors'])}")
        for name, text in docs.items():
            notes.append(f"  {name} | text {texts.setdefault(text, len(texts) + 1)}")
    for text, number in texts.items():
        notes.append(f"\n--- Text {number} ---\n{text}")
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{package}-licenses.txt").write_bytes("\n".join(notes).encode("utf-8"))
    (out / f"{package}-rust.html").write_bytes((rust / "COPYRIGHT-library.html").read_bytes())
    print(f"{package} ({target}): {len(packages)} dependencies, {len(texts)} distinct texts")


if __name__ == "__main__":
    collect(sys.argv[1], sys.argv[2], Path(sys.argv[3]))
