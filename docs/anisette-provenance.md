# Anisette provenance

Apple's sign-in will not talk to a client that cannot produce anisette data, a
machine fingerprint that normally comes from Apple's own software. Pear Passwords
gets it from a small server in a podman container on `127.0.0.1:6969`: Apple's
Windows ADI library, `CoreADI64.dll` from iCloud for Windows, run under Wine by
Pear's loader (`anisette/loader`), which is built on Dadoum's
[apple-crates](https://tangled.org/dadoum.zone/apple-crates). This document says
exactly where that code and that DLL come from, and which parts of the chain are
authenticated and which are not.

## Why Windows

Until 2.0.4 the container ran [anisette-v3-server](https://github.com/Dadoum/anisette-v3-server),
which loads the ADI libraries from Apple Music for Android. Since October 2026
Apple's GrandSlam compares the platform a client names in `X-Mme-Client-Info`
with the platform of the ADI library that made its one-time password, and Apple ID
sign-in is not served to Android clients at all
([anisette-v3-server#61](https://github.com/Dadoum/anisette-v3-server/issues/61)).
Measured on 2026-11-11 with GrandSlam's first sign-in step for an account that
does not exist, where the right answer is an ordinary "wrong account" error:

| ADI library | Client identity | Answer |
| --- | --- | --- |
| Android (anisette-v3-server) | Pear's Mac identity | `-80045` |
| Android | `<PC> <Windows;…> <com.apple.AuthKit/1 (com.apple.akd/1.0)>` | HTTP 403 |
| Windows (`CoreADI64.dll`) | `<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKitWin/7.3 (com.apple.iCloud/15.10.0.39)>` | `-20970`, ordinary |
| Windows | Pear's Mac identity | `-80044` |

So the server runs the Windows DLL, and Pear names itself as iCloud for Windows
on every account call (`backend/icp/const.py`).

## What the container is

`pear-coreadi.exe`, a Windows program built from `anisette/loader` against
apple-crates, run by Wine (Fedora's `wine-core`, 64-bit only). It loads
`CoreADI64.dll` and nothing else from Apple, provisions the machine with Apple
once, and then answers `GET /` with a fresh set of machine headers. It serves
nothing else but `/healthz`.

The machine is the Wine prefix in the podman volume `pear-passwords-anisette`:
CoreADI keeps its provisioning there, and that identity is what Apple binds 2FA
trust to, which is why the volume outlives restarts. CoreADI also derives the
device id from the network adapter's MAC address and the computer name. A
container gets fresh ones on every start, so the unit fixes both: the MAC to one
locally administered address, the computer name to the host's machine id (`%m`),
so that two machines never present the same device. Apple sees the machine id only
hashed into that device id.

2.0's Android identity stays in the old `icp-anisette` volume, unused.
`./uninstall.sh --purge` deletes both.

## Which source it is built from

    repository  https://tangled.org/dadoum.zone/apple-crates
    commit      b6e2ac2e5eb971fed221e298a043d6a61402645b
    date        2026-10-27
    license     not declared in the repository: there is no license file at this
                commit. The author has said on anisette-v3-server#61 (2026-11-12) that
                apple-crates will be under MPL, replacing the LGPL-2.1-or-later he named
                first, without naming an MPL version, and that the license file will come
                with a later update. Until it does, Pear does not state a version: the
                image's license label says `MIT AND LicenseRef-apple-crates-undeclared`.

`anisette/Containerfile` builds against that commit and nothing else. It fetches
the commit by its full 40-character SHA and aborts if `git rev-parse HEAD` does
not come back equal to it. The loader uses three of its crates: `adi`,
`library-coreadi` (which loads the DLL) and `grandslam` (which provisions). Every
crates.io dependency is pinned, with its checksum, by `anisette/loader/Cargo.lock`,
and the build runs `cargo build --locked`, which refuses to change it.

The image tag is the apple-crates revision plus the id of Pear's own recipe,
printed by `anisette/recipe-id.sh`: a hash of every file in `anisette/` that goes
into the image. Both are also labels on the image:

    podman image inspect --format \
        '{{index .Labels "io.github.dragosol.pear-passwords.apple-crates.revision"}} {{index .Labels "io.github.dragosol.pear-passwords.recipe"}}' \
        localhost/pear-passwords-anisette:b6e2ac2e5eb971fed221e298a043d6a61402645b-<recipe>

Build it with `anisette/build.sh`. `install.sh` does this for you if no image
with that revision and recipe exists, and then restarts the unit so it runs the
new image. Nothing is pulled from a registry except the two base images, which
are pinned by digest, and every distribution package either stage installs is pinned
by its SHA-256 (below).

### Distribution packages

Both stages install packages from Debian and Fedora, and a package set that moves under the same
recipe would change what the image runs. So neither stage installs from a live repository:

- **Build stage (Debian).** apt is pointed at [snapshot.debian.org](https://snapshot.debian.org)
  at `DEBIAN_SNAPSHOT` (`20261104T212339Z`, the date the pinned Rust image itself was made
  from), a frozen archive whose Release files Debian signed. It only downloads first. The build
  then refuses to install unless the set of `.deb` files is exactly the one in
  `anisette/builder-debs.lock`, file for file, and each matches its SHA-256 there. These are
  `git`, `ca-certificates` and the MinGW cross compiler, plus their dependencies.
- **Runtime stage (Fedora).** `anisette/runtime-rpms.lock` lists the full closure of `wine-core
  wine-common python3 ca-certificates shadow-utils` over the digest-pinned base image (305
  packages). Each is a Fedora-signed copy on `kojipkgs.fedoraproject.org`, Fedora's build
  archive. Koji eventually deletes the signed copy of a superseded build but keeps the unsigned
  RPM and its signature header, so when a signed copy is gone the build puts the identical file
  back together from those two. The build downloads exactly those files, refuses any whose
  SHA-256 differs, and refuses any not signed by the Fedora 44 key that is already in the base
  image (`rpmkeys --checksig` with `_pkgverify_level all`). Only then does it install exactly
  that set with `rpm`, so a missing dependency fails the build instead of being fetched.
  `openh264`, Cisco's binary, is excluded (Fedora may not serve it from Koji); Fedora's
  `noopenh264` stub takes its place, and the loader never decodes video.

Both lock files are part of the recipe id, so a re-pin produces a new image tag.
`tools/pin-anisette-packages.py` regenerates them from the values in the Containerfile, and
re-pinning is released as a reviewed change like any other.

The loader (Pear's code, MIT) uses apple-crates' files unmodified and is built on
this machine, never distributed as a binary. Pear's repository contains none of
apple-crates' files: the source is fetched from its own repository at the pinned
commit, so whichever license it ends up declaring travels with it.

### Provisioning's TLS to Apple

`grandslam` talks to `gsa.apple.com` with reqwest over rustls, verifying the
certificate chain against the system roots plus Apple Root CA, which it bundles
(the same certificate as `backend/icp/certs/apple-root-ca.pem`). Peer
verification is never turned off. The provisioning endpoints come from Apple's
URL bag, fetched over that same verified connection.

## The DLL, and how it is delivered

`CoreADI64.dll` is Apple's, closed source, and its licence does not allow Pear to
redistribute it, so it is not in this repository or in the image. On first start
`anisette/entrypoint.sh` runs `anisette/fetch-coreadi.py`, which takes it from the
Microsoft Store package of iCloud for Windows, downloaded anonymously (no
account) through the Store's delivery service:

    product   9PKTQ5699M62 (iCloud for Windows, Apple Inc.)
    package   AppleInc.iCloud_15.11.50.0_x64__nzyj5cx40ttqa  (359 MB)
    sha256    65336cb25cb7c5a2f2b5528b3d1c66abb005935743b79e62a77bba4265f0dc4b
    sha1      LelZ3lLBeMeDHJoPwsyNJ5isGT8=  (as the Store lists it)
    package   AppleInc.iCloud_15.10.39.0_x64__nzyj5cx40ttqa  (337 MB)
    sha256    bdca7b5b8b2819d758cd7ba4ea25bd87b7cca1ae7dc25627e6cd02248d8d38ca
    sha1      P1Kpw7IV6KPQTx4bY13iRTC5uyA=  (as the Store lists it)
    member    iCloud/CoreADI64.dll (the same file in both packages)
    sha256    687133100a588c9da6e12d14b0a7a40be6c0870bd93cac9486866576f83298b0
    version   iCloud for Windows 15.10.0.39 (its own version resource, in both)

Two packages are pinned because the Store keeps an older iCloud only for a while
after Apple ships a new one, and during the rollout its servers disagree: on
2026-12-03 each sync listed one of 15.10.39 and 15.11.50 but never both, so a
fetch pinned to 15.10.39 alone failed most of the time. The fetcher takes the
newest pinned package a sync lists, and retries the sync up to six times before
giving up. A version that is not pinned is never taken.

The Store hands out a download URL that expires within hours, so the URL is not
pinned: it is asked for on each fetch. What is pinned, in `anisette/coreadi.sha256`,
is what it serves. The fetcher picks the package by its moniker and by the SHA-1
the Store lists for it, downloads it, and refuses it unless its SHA-256 matches;
then it refuses the DLL inside unless that matches too. Only then is the DLL
written to the volume. The rest of the package is deleted.

Nothing from the Store is trusted before its digest is checked, so the fetch is bounded first:
each catalog and delivery-service reply is refused past 8 MiB, the package past 400 MiB
(by its `Content-Length` and by the running total, whichever trips first), and the whole fetch
stops after 30 minutes. A refused fetch installs nothing.

The 30 minutes are end to end, not per read. A timer (`SIGALRM`) stops the fetch
wherever it is blocked, so a server that drips a byte at a time, or sends headers
that never finish, cannot hold first-run setup open; each socket read has its own
timeout as well, and the read loops check the clock after every read.
`entrypoint.sh` runs the fetcher under `timeout -k 10 1860`, which kills it a
minute after the deadline if even the timer could not fire (a stuck DNS lookup),
and the next fetch clears the staging directory a killed one left behind.
Redirects are refused, at every request: nothing in the Store's protocol
redirects, and urllib's default handler would read each intermediate body whole,
outside the caps. A redirect stops the fetch with its body unread.

The Store's delivery host chains to Microsoft Root Certificate Authority 2011,
which most Linux CA bundles leave out, so that one root
(`anisette/microsoft-root-ca-2011.pem`, SHA-256
`847DF6A7…ED7C61`) is the only anchor trusted for it. The product lookup
uses the system CA bundle. The package itself comes from Microsoft's CDN over
plain HTTP; the digests are what make it safe to use.

Every start checks the DLL in the volume again, and a mismatch stops the server
rather than being reported next to a running one: the volume outlives the image
and is writable, so an earlier start having written it is not evidence. The gate,
the digests and the CA file are root-owned and read-only in the image, and the
server runs as an unprivileged user.

### When the Store stops offering the pinned packages

The fetch then fails with "the Store offers none of …", naming what it does
list, and nothing is installed. A DLL already in the volume keeps working. To
move to a newer iCloud, add the new package's moniker and SHA-1 to `PACKAGES` in
`fetch-coreadi.py` and its SHA-256 to `coreadi.sha256`. If its `CoreADI64.dll`
differs, record the new DLL's SHA-256 too (the gate then needs to accept both, or
existing volumes stop starting), check that the loader still provisions with it,
and release that as a reviewed change.

## Summary of what is and is not authenticated

| Link | Status |
| --- | --- |
| apple-crates revision | Pinned to a full commit SHA and enforced at build time |
| Loader binary | Built here from Pear's source and that revision, labelled with both |
| Rust dependencies | Pinned with checksums by `Cargo.lock`, built `--locked` |
| Provisioning TLS to Apple | Verified against system roots plus Apple Root CA |
| Base images | Pinned by digest |
| Debian packages (build stage) | Frozen snapshot, exact `.deb` set and SHA-256 per file in `builder-debs.lock` |
| Fedora packages (runtime) | Exact RPM set and SHA-256 per file in `runtime-rpms.lock`, each signature-checked against Fedora 44's key |
| Build reproducibility | Every input is pinned by hash, but the image is not bit-reproducible (file times, layer metadata); the revision and recipe labels name it |
| apple-crates history | Trusted, not independently verified; commits not signature-checked |
| apple-crates license | Not declared at the pinned commit (no license file); the author has said MPL, version unstated |
| DLL origin | The Microsoft Store's iCloud for Windows package, Apple Inc. |
| Store delivery TLS | Microsoft Root Certificate Authority 2011 only |
| Package and DLL bytes | Pinned by SHA-256 in `coreadi.sha256`, enforced before the DLL is written and on every start |
| Store fetch size and time | Replies capped at 8 MiB, the package at 400 MiB, the whole fetch at 30 minutes |
| Download URL | Not pinned; it expires within hours. Only what it serves is checked |
| Package signature | The MSIX's own signature is not verified; the digests stand in for it |
| What the DLL does | Closed source and unaudited; pinning names the bytes, not their behaviour |
