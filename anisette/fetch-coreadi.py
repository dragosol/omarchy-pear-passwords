#!/usr/bin/env python3
"""Fetch Apple's CoreADI64.dll from the iCloud for Windows package in the Microsoft Store.

Usage: fetch-coreadi.py OUTPUT_DIR

The Store hands packages out through its Windows Update delivery service (FE3): a cookie, a sync
of the product's category, then a short-lived download URL per file. No account is involved. The
URL expires within hours, so it is asked for on each fetch; what is pinned is the package itself:
its moniker, the SHA-1 digest the service lists for it, and the SHA-256 of the package and of the
one DLL taken from it (coreadi.sha256). Anything else is refused before it is written to
OUTPUT_DIR. Only CoreADI64.dll is kept; the rest of the package (about 350 MB) is deleted.

More than one package is pinned, because the Store keeps offering an older iCloud only for a
while after Apple ships a new one, and during a rollout its servers disagree about which versions
they list. Every pinned package carries the same DLL, so which one is fetched changes nothing.

Standard library only. The Store's FE3 host chains to Microsoft Root Certificate Authority 2011,
which most Linux CA bundles leave out, so that one root (microsoft-root-ca-2011.pem) is the only
anchor trusted for it. The catalog lookup uses the system's CA bundle. The package download itself
is plain HTTP on Microsoft's CDN; the digests are what make it safe to use.
"""

import base64
import hashlib
import json
import os
import shutil
import signal
import ssl
import sys
import tempfile
import time
import urllib.request
import uuid
import xml.etree.ElementTree as ET
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
PRODUCT_ID = "9PKTQ5699M62"
# Package moniker -> the SHA-1 the Store lists for it, newest first. Each package's SHA-256 is in
# coreadi.sha256 under package_name(moniker).
PACKAGES = {
    "AppleInc.iCloud_15.11.50.0_x64__nzyj5cx40ttqa": "LelZ3lLBeMeDHJoPwsyNJ5isGT8=",
    "AppleInc.iCloud_15.10.39.0_x64__nzyj5cx40ttqa": "P1Kpw7IV6KPQTx4bY13iRTC5uyA=",
}
SYNC_TRIES = 6
pause = time.sleep
MEMBER = "iCloud/CoreADI64.dll"
DLL_NAME = "CoreADI64.dll"
STAGING = ".fetch-"

CATALOG = (f"https://displaycatalog.mp.microsoft.com/v7.0/products/{PRODUCT_ID}"
           "?market=US&languages=en-US")
FE3 = "https://fe3.delivery.mp.microsoft.com/ClientWebService/client.asmx"
FE3_SECURED = FE3 + "/secured"
WU_NS = "{http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService}"
UA = "Windows-Update-Agent/10.0.10011.16384 Client-Protocol/2.0"
# What the sync claims to be: a current Windows 10 desktop. These attributes and the installed-update
# ids below are the ones Store clients send (as StoreLib and store.rg-adguard do); with fewer of
# them the service answers with an empty sync.
DEVICE = ("BranchReadinessLevel=CB;CurrentBranch=rs_prerelease;OEMModel=Virtual Machine;"
          "FlightRing=WIS;AttrDataVer=21;SystemManufacturer=Microsoft Corporation;"
          "InstallLanguage=en-US;OSUILocale=en-US;InstallationType=Client;"
          "FlightingBranchName=external;FirmwareVersion=Hyper-V UEFI Release v2.5;"
          "SystemProductName=Virtual Machine;OSSkuId=48;FlightContent=Branch;App=WU;"
          "OEMName_Uncleaned=Microsoft Corporation;AppVer=10.0.16184.1001;"
          "OSArchitecture=AMD64;SystemSKU=None;UpdateManagementGroup=2;"
          "IsFlightingEnabled=1;IsDeviceRetailDemo=0;TelemetryLevel=3;"
          "OSVersion=10.0.16184.1001;DeviceFamily=Windows.Desktop;")
INSTALLED = (1, 2, 3, 11, 19, 544, 549, 2359974, 2359977, 5169044, 8788830, 23110993, 23110994,
             54341900, 54343656, 59830006, 59830007, 59830008, 60484010, 62450018, 62450019,
             62450020, 66027979, 66053150, 97657898, 98822896, 98959022, 98959023, 98959024,
             98959025, 98959026)


def die(message: str) -> None:
    print(f"fetch-coreadi: {message}", file=sys.stderr)
    sys.exit(1)


def digests() -> dict:
    out = {}
    with open(os.path.join(HERE, "coreadi.sha256")) as f:
        for line in f:
            if line.strip() and not line.lstrip().startswith("#"):
                digest, name = line.split()
                out[name] = digest
    return out


SYSTEM_TLS = ssl.create_default_context()
FE3_TLS = ssl.create_default_context(cafile=os.path.join(HERE, "microsoft-root-ca-2011.pem"))


# Nothing the Store sends is trusted before its digest is checked, so its size and time are
# bounded first: a reply that is too big or too slow stops the fetch instead of filling memory,
# the volume or the start-up. The catalog and SOAP replies are a few hundred KB; the package is
# about 350 MB.
#
# The deadline is end to end. A timer (SIGALRM) ends the fetch when it runs out, wherever it is
# blocked, so a server that drips one byte at a time cannot hold it open; every socket read also
# has its own timeout, and the read loops check the clock after each read. entrypoint.sh runs the
# fetch under timeout(1) as well, which kills it if even the timer cannot fire (a stuck DNS
# lookup).
#
# Redirects are refused. Nothing in the Store's protocol redirects, and urllib's default handler
# reads each intermediate body whole before following it, outside any cap. A redirect stops the
# fetch with its body unread.
MAX_REPLY = 8 << 20
MAX_PACKAGE = 400 << 20
FETCH_SECONDS = 30 * 60
DEADLINE = time.monotonic() + FETCH_SECONDS
READ = 1 << 16


def out_of_time(*_) -> None:
    die("the Store fetch took longer than 30 minutes; nothing was installed")


def arm_deadline() -> None:
    signal.signal(signal.SIGALRM, out_of_time)
    signal.setitimer(signal.ITIMER_REAL, max(DEADLINE - time.monotonic(), 0.001))


def remaining(cap: float) -> float:
    left = DEADLINE - time.monotonic()
    if left <= 0:
        out_of_time()
    return min(cap, left)


class RefuseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        fp.close()
        die(f"the Store redirected {req.full_url} ({code}); nothing was installed")


def opener(tls=None) -> urllib.request.OpenerDirector:
    handlers = [RefuseRedirect()]
    if tls is not None:
        handlers.append(urllib.request.HTTPSHandler(context=tls))
    return urllib.request.build_opener(*handlers)


def bounded(resp, cap: int, timeout: float, sink) -> int:
    """Pass resp's body to sink as it arrives; stop past cap bytes or past the deadline."""
    total = 0
    while chunk := resp.read1(READ):
        total += len(chunk)
        if total > cap:
            return total
        remaining(timeout)
        sink(chunk)
    return total


def request(url: str, *, body: str | None = None, tls=SYSTEM_TLS, timeout: int = 60) -> bytes:
    headers = {"User-Agent": UA}
    if body is not None:
        headers["Content-Type"] = "application/soap+xml; charset=utf-8"
    req = urllib.request.Request(url, data=body.encode() if body is not None else None,
                                 headers=headers)
    parts = []
    with opener(tls).open(req, timeout=remaining(timeout)) as resp:
        total = bounded(resp, MAX_REPLY, timeout, parts.append)
    if total > MAX_REPLY:
        die(f"a Store reply was larger than {MAX_REPLY} bytes; nothing was installed")
    return b"".join(parts)


def soap(action: str, to: str, body: str) -> ET.Element:
    now = time.gmtime()
    created = time.strftime("%Y-%m-%dT%H:%M:%SZ", now)
    expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 300))
    envelope = f"""<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header>
<a:Action s:mustUnderstand="1">http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService/{action}</a:Action>
<a:MessageID>urn:uuid:{uuid.uuid4()}</a:MessageID><a:To s:mustUnderstand="1">{to}</a:To>
<o:Security s:mustUnderstand="1" xmlns:o="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
<Timestamp xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"><Created>{created}</Created><Expires>{expires}</Expires></Timestamp>
<wuws:WindowsUpdateTicketsToken wsu:id="ClientMSA" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:wuws="http://schemas.microsoft.com/msus/2014/10/WindowsUpdateAuthorization"><TicketType Name="MSA" Version="1.0" Policy="MBI_SSL"><User /></TicketType></wuws:WindowsUpdateTicketsToken>
</o:Security></s:Header><s:Body>{body}</s:Body></s:Envelope>"""
    return ET.fromstring(request(to, body=envelope, tls=FE3_TLS))


def category_id() -> str:
    product = json.loads(request(CATALOG))["Product"]
    for sku in product.get("DisplaySkuAvailabilities") or []:
        data = (sku.get("Sku") or {}).get("Properties", {}).get("FulfillmentData") or {}
        if data.get("WuCategoryId"):
            return data["WuCategoryId"]
    die(f"the Store catalog lists no download category for {PRODUCT_ID}")


def cookie() -> str:
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    root = soap("GetCookie", FE3, f"""<GetCookie xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">
<oldCookie></oldCookie><lastChange>2015-10-21T17:01:07.1472913Z</lastChange><currentTime>{stamp}</currentTime>
<protocolVersion>1.40</protocolVersion></GetCookie>""")
    for el in root.iter():
        if el.tag.endswith("EncryptedData") and el.text:
            return el.text.strip()
    die("the Store's delivery service gave no cookie")


def package_name(moniker: str) -> str:
    return moniker.split("__")[0] + ".msix"


def update_identity(encrypted: str, category: str) -> tuple[str, str, str]:
    """The moniker, update id and revision of the newest pinned package the Store offers.

    The Store's servers do not all list the same versions while a new iCloud rolls out, so a
    sync without any pinned package is retried a few times before the fetch gives up."""
    for attempt in range(SYNC_TRIES):
        offered = sync(encrypted, category)
        for moniker in PACKAGES:
            if moniker in offered:
                return (moniker, *offered[moniker])
        if attempt + 1 < SYNC_TRIES:
            pause(remaining(5))
    die(f"the Store offers none of {', '.join(PACKAGES)} (it lists "
        f"{', '.join(sorted(offered)) or 'nothing'}); a newer iCloud needs its digests "
        "re-recorded (docs/anisette-provenance.md)")


def sync(encrypted: str, category: str) -> dict:
    """Moniker -> (update id, revision) for every package in the product's category."""
    root = soap("SyncUpdates", FE3, f"""<SyncUpdates xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">
<cookie><Expiration>2045-03-11T02:02:48Z</Expiration><EncryptedData>{encrypted}</EncryptedData></cookie><parameters>
<ExpressQuery>false</ExpressQuery><InstalledNonLeafUpdateIDs>{"".join(f"<int>{i}</int>" for i in INSTALLED)}</InstalledNonLeafUpdateIDs>
<OtherCachedUpdateIDs></OtherCachedUpdateIDs><SkipSoftwareSync>false</SkipSoftwareSync>
<NeedTwoGroupOutOfScopeUpdates>true</NeedTwoGroupOutOfScopeUpdates>
<FilterAppCategoryIds><CategoryIdentifier><Id>{category}</Id></CategoryIdentifier></FilterAppCategoryIds>
<TreatAppCategoryIdsAsInstalled>true</TreatAppCategoryIdsAsInstalled><AlsoPerformRegularSync>false</AlsoPerformRegularSync>
<ComputerSpec/><ExtendedUpdateInfoParameters><XmlUpdateFragmentTypes><XmlUpdateFragmentType>Extended</XmlUpdateFragmentType></XmlUpdateFragmentTypes>
<Locales><string>en-US</string><string>en</string></Locales></ExtendedUpdateInfoParameters><ClientPreferredLanguages><string>en-US</string></ClientPreferredLanguages>
<ProductsParameters><SyncCurrentVersionOnly>false</SyncCurrentVersionOnly><DeviceAttributes>{DEVICE}</DeviceAttributes>
<CallerAttributes>Interactive=1;IsSeeker=0;</CallerAttributes><Products/></ProductsParameters></parameters></SyncUpdates>""")
    offered = {}
    for info in root.iter(WU_NS + "UpdateInfo"):
        xml = info.find(WU_NS + "Xml")
        if xml is None or not xml.text:
            continue
        inner = ET.fromstring("<r>" + xml.text + "</r>")
        identity = inner.find("UpdateIdentity")
        if identity is None or inner.find(".//SecuredFragment") is None:
            continue
        for e in inner.iter("AppxMetadata"):
            if (e.get("PackageMoniker") or "").startswith("AppleInc.iCloud_"):
                offered[e.get("PackageMoniker")] = (identity.get("UpdateID"),
                                                    identity.get("RevisionNumber"))
    return offered


def package_url(update: str, revision: str, sha1: str) -> str:
    root = soap("GetExtendedUpdateInfo2", FE3_SECURED, f"""<GetExtendedUpdateInfo2 xmlns="http://www.microsoft.com/SoftwareDistribution/Server/ClientWebService">
<updateIDs><UpdateIdentity><UpdateID>{update}</UpdateID><RevisionNumber>{revision}</RevisionNumber></UpdateIdentity></updateIDs>
<infoTypes><XmlUpdateFragmentType>FileUrl</XmlUpdateFragmentType></infoTypes><deviceAttributes>{DEVICE}</deviceAttributes></GetExtendedUpdateInfo2>""")
    for location in root.iter(WU_NS + "FileLocation"):
        if location.findtext(WU_NS + "FileDigest") == sha1:
            url = location.findtext(WU_NS + "Url") or ""
            if url.startswith(("http://", "https://")) and ".delivery.mp.microsoft.com/" in url:
                return url
    die(f"the Store gave no download with SHA-1 {sha1}")


def download(url: str, path: str) -> tuple[str, str]:
    sha1, sha256 = hashlib.sha1(), hashlib.sha256()
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with opener().open(req, timeout=remaining(120)) as resp, open(path, "wb") as out:
        length = resp.headers.get("Content-Length")
        if length and length.isdigit() and int(length) > MAX_PACKAGE:
            die(f"the Store offers {length} bytes, more than {MAX_PACKAGE}; nothing was installed")

        def sink(chunk: bytes) -> None:
            sha1.update(chunk)
            sha256.update(chunk)
            out.write(chunk)
        if bounded(resp, MAX_PACKAGE, 120, sink) > MAX_PACKAGE:
            die(f"the download passed {MAX_PACKAGE} bytes; nothing was installed")
    return base64.b64encode(sha1.digest()).decode(), sha256.hexdigest()


def main() -> None:
    if len(sys.argv) != 2:
        die("usage: fetch-coreadi.py OUTPUT_DIR")
    out_dir = sys.argv[1]
    arm_deadline()
    # A fetch that timeout(1) killed leaves its staging directory behind; clear it.
    for name in os.listdir(out_dir):
        if name.startswith(STAGING):
            shutil.rmtree(os.path.join(out_dir, name), ignore_errors=True)
    pinned = digests()
    print("fetch-coreadi: asking the Microsoft Store for iCloud for Windows", file=sys.stderr)
    moniker, update, revision = update_identity(cookie(), category_id())
    name, sha1_pinned = package_name(moniker), PACKAGES[moniker]
    url = package_url(update, revision, sha1_pinned)
    with tempfile.TemporaryDirectory(prefix=STAGING, dir=out_dir) as tmp:
        package = os.path.join(tmp, name)
        print(f"fetch-coreadi: downloading {moniker} (about 350 MB)", file=sys.stderr)
        sha1, sha256 = download(url, package)
        if sha1 != sha1_pinned or sha256 != pinned[name]:
            die(f"the package does not match coreadi.sha256 (sha256 {sha256}); nothing was installed")
        with zipfile.ZipFile(package) as z, z.open(MEMBER) as src:
            data = src.read()
        os.remove(package)
        if hashlib.sha256(data).hexdigest() != pinned[DLL_NAME]:
            die(f"{MEMBER} does not match coreadi.sha256; nothing was installed")
        staged = os.path.join(tmp, DLL_NAME)
        with open(staged, "wb") as f:
            f.write(data)
        os.chmod(staged, 0o444)
        os.replace(staged, os.path.join(out_dir, DLL_NAME))
    signal.setitimer(signal.ITIMER_REAL, 0)
    print(f"fetch-coreadi: installed {DLL_NAME} (sha256 {pinned[DLL_NAME]})", file=sys.stderr)


if __name__ == "__main__":
    main()
