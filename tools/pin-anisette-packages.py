#!/usr/bin/env python3
"""Re-pin the distribution packages the anisette image installs (maintainer tool).

The image never installs a package it was not told the hash of. Its two lock files say exactly
which packages, and the build refuses anything else:

  anisette/builder-debs.lock   the Debian packages the build stage installs, resolved from
                               snapshot.debian.org at DEBIAN_SNAPSHOT (a frozen archive), as
                               "sha256  file.deb"
  anisette/runtime-rpms.lock   the Fedora packages the runtime stage installs, the full closure
                               over the digest-pinned base image, as "sha256  url", each url a
                               Fedora-signed copy on kojipkgs.fedoraproject.org (Koji deletes
                               these in time; the Containerfile then rebuilds the same
                               file from the unsigned RPM and the cached signature)

Run it only to move to newer packages, and release the result as a reviewed change. It reads
the base images, the snapshot and the package names from anisette/Containerfile, so nothing
here can drift from what the build uses.

Usage: tools/pin-anisette-packages.py
"""
import hashlib
import os
import re
import subprocess
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANISETTE = os.path.join(ROOT, "anisette")
KOJI = "https://kojipkgs.fedoraproject.org/packages"


def containerfile_arg(name: str) -> str:
    text = open(os.path.join(ANISETTE, "Containerfile")).read()
    m = re.search(rf"^ARG {name}=(.+)$", text, re.M)
    if not m:
        sys.exit(f"pin: no ARG {name} in Containerfile")
    return m.group(1)


def podman(image: str, script: str) -> str:
    return subprocess.run(["podman", "run", "--rm", image, "sh", "-euc", script],
                          check=True, capture_output=True, text=True).stdout


def pin_debian() -> None:
    image = containerfile_arg("RUST_BUILDER")
    snapshot = containerfile_arg("DEBIAN_SNAPSHOT")
    packages = containerfile_arg("BUILDER_PACKAGES").strip('"')
    out = podman(image, f"""
sed -i -e 's|^URIs: http://deb.debian.org/debian-security$|URIs: http://snapshot.debian.org/archive/debian-security/{snapshot}|' \
       -e 's|^URIs: http://deb.debian.org/debian$|URIs: http://snapshot.debian.org/archive/debian/{snapshot}|' \
       /etc/apt/sources.list.d/debian.sources
apt-get -o Acquire::Check-Valid-Until=false update -q >/dev/null
apt-get install --no-install-recommends -y --download-only {packages} >/dev/null
cd /var/cache/apt/archives && sha256sum *.deb""")
    lines = sorted(l for l in out.splitlines() if l.endswith(".deb"))
    with open(os.path.join(ANISETTE, "builder-debs.lock"), "w") as f:
        f.write(f"# Debian packages for the build stage, from snapshot.debian.org at {snapshot}.\n"
                f"# Requested: {packages}. Written by tools/pin-anisette-packages.py.\n")
        f.write("\n".join(lines) + "\n")
    print(f"pin: {len(lines)} Debian packages", file=sys.stderr)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Koji redirects a build it may not serve (openh264) to a web page; hashing that page
        # would pin garbage. Every package must be served by Koji itself.
        sys.exit(f"pin: {req.full_url} redirects to {newurl}; Koji does not serve it")


OPENER = urllib.request.build_opener(NoRedirect)


def sha256_url(url: str) -> str:
    h = hashlib.sha256()
    with OPENER.open(url, timeout=120) as resp:
        first = True
        while chunk := resp.read(1 << 20):
            if first and not chunk.startswith(b"\xed\xab\xee\xdb"):
                sys.exit(f"pin: {url} is not an RPM")
            first = False
            h.update(chunk)
    return h.hexdigest()


def pin_fedora() -> None:
    image = containerfile_arg("RUNTIME")
    packages = containerfile_arg("RUNTIME_PACKAGES").strip('"')
    key = containerfile_arg("FEDORA_KEY_ID")
    exclude = containerfile_arg("RUNTIME_EXCLUDE").strip('"')
    q = "%{NAME} %{VERSION} %{RELEASE} %{ARCH} %{SOURCERPM}\\n"
    out = podman(image, f"""
rpm -qa --qf '{q}' | sort > /tmp/before
microdnf install -y --setopt=install_weak_deps=0 --exclude={exclude} {packages} >/dev/null
rpm -qa --qf '{q}' | sort > /tmp/after
comm -13 /tmp/before /tmp/after""")
    rows = [l.split() for l in out.splitlines() if l.strip()]
    entries = []
    for name, ver, rel, arch, srpm in rows:
        src = re.fullmatch(r"(.+)-([^-]+)-([^-]+)\.src\.rpm", srpm)
        if not src:
            sys.exit(f"pin: cannot read source package {srpm}")
        sname, sver, srel = src.groups()
        url = f"{KOJI}/{sname}/{sver}/{srel}/data/signed/{key}/{arch}/{name}-{ver}-{rel}.{arch}.rpm"
        entries.append((sha256_url(url), url))
        print(f"pin: {name}-{ver}-{rel}.{arch}", file=sys.stderr)
    entries.sort(key=lambda e: e[1])
    with open(os.path.join(ANISETTE, "runtime-rpms.lock"), "w") as f:
        f.write(f"# Fedora packages for the runtime stage: the closure of {packages} over the base\n"
                f"# image without {exclude}, Fedora-signed (key {key}) copies from Koji. Written by tools/pin-anisette-packages.py.\n")
        f.write("".join(f"{s}  {u}\n" for s, u in entries))
    print(f"pin: {len(entries)} Fedora packages", file=sys.stderr)


if __name__ == "__main__":
    pin_debian()
    pin_fedora()
