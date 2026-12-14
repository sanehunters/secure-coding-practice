#!/usr/bin/env python3
"""dep_check: is a dependency safe to add? (stdlib only, read-only HTTP lookups, ~1-3 s)

Run ONLY when adding/upgrading a dependency or reviewing a legacy one. Checks:
  1. the package exists in its registry (catches hallucinated / typosquatted names),
  2. latest stable version and whether the package/version is deprecated or yanked,
  3. known vulnerabilities and malicious-package reports for the version (OSV.dev),
  4. whether any of those CVEs is actively exploited (CISA KEV, cached 24 h).
Runtimes/frameworks: --eol <product> <version> checks end-of-life via endoflife.date.

Usage:
  python3 -I dep_check.py npm:lodash@4.17.15 pypi:requests go:github.com/gin-gonic/gin@v1.9.0
  python3 -I dep_check.py --eol python 3.8
Ecosystems: npm pypi go crates rubygems packagist nuget maven pub hex (maven:group:artifact@ver)
Exit code: 0 = OK, 1 = problems found (vulnerable, malicious, deprecated, missing, EOL), 2 = usage/network error.
"""
import json, os, re, sys, threading, time, urllib.error, urllib.parse, urllib.request

UA = {"User-Agent": "secure-coding-practice-dep-check (+https://github.com/sanehunters/secure-coding-practice)"}
CACHE = os.path.join(os.environ.get("XDG_CACHE_HOME", os.path.expanduser("~/.cache")), "secure-coding-practice-data")
KEV_LOCK = threading.Lock()
OSV_ECO = {"npm": "npm", "pypi": "PyPI", "go": "Go", "crates": "crates.io", "rubygems": "RubyGems",
           "packagist": "Packagist", "nuget": "NuGet", "maven": "Maven", "pub": "Pub", "hex": "Hex"}


def get(url, data=None, timeout=12):
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data else None,
                                 headers={**UA, **({"Content-Type": "application/json"} if data else {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read()
    return body if url.endswith(".xml") else json.loads(body)


def q(s):
    return urllib.parse.quote(s, safe="")


def stable(vs):
    vs = [v for v in vs if not re.search(r"(?i)[-.](alpha|beta|rc|pre|preview|dev|snapshot)|-", v)]
    return vs[-1] if vs else None


def registry(eco, name, ver):
    """-> (latest, deprecated_msg or None). Raises urllib.error.HTTPError(404) if missing."""
    if eco == "npm":
        meta = get(f"https://registry.npmjs.org/{q(name).replace('%40', '@')}/latest")
        dep = meta.get("deprecated")
        if ver:
            dep = get(f"https://registry.npmjs.org/{q(name).replace('%40', '@')}/{q(ver)}").get("deprecated") or dep
        return meta["version"], dep
    if eco == "pypi":
        d = get(f"https://pypi.org/pypi/{q(name)}/json")
        dep = None
        if any("Development Status :: 7 - Inactive" in c for c in d["info"].get("classifiers", [])):
            dep = "marked Inactive on PyPI"
        if ver and any(f.get("yanked") for f in d.get("releases", {}).get(ver, [])):
            dep = f"version {ver} is yanked"
        return d["info"]["version"], dep
    if eco == "go":
        esc = re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), name)
        return get(f"https://proxy.golang.org/{esc}/@latest")["Version"], None
    if eco == "crates":
        d = get(f"https://crates.io/api/v1/crates/{q(name)}")
        dep = None
        if ver:
            for v in d.get("versions", []):
                if v["num"] == ver and v.get("yanked"):
                    dep = f"version {ver} is yanked"
        return d["crate"].get("max_stable_version") or d["crate"]["max_version"], dep
    if eco == "rubygems":
        return get(f"https://rubygems.org/api/v1/versions/{q(name)}/latest.json")["version"], None
    if eco == "packagist":
        d = get(f"https://repo.packagist.org/p2/{name}.json")["packages"][name]
        ab = d[0].get("abandoned")
        return d[0]["version"], (f"abandoned (use {ab})" if isinstance(ab, str) else "abandoned" if ab else None)
    if eco == "nuget":
        return stable(get(f"https://api.nuget.org/v3-flatcontainer/{name.lower()}/index.json")["versions"]), None
    if eco == "pub":
        d = get(f"https://pub.dev/api/packages/{q(name)}")
        return d["latest"]["version"], ("discontinued" + (f" (use {d['replacedBy']})" if d.get("replacedBy") else "")) if d.get("isDiscontinued") else None
    if eco == "hex":
        d = get(f"https://hex.pm/api/packages/{q(name)}")
        ret = d.get("retirements", {}).get(ver) if ver else None
        return d.get("latest_stable_version") or d.get("latest_version"), (f"version {ver} retired: {ret.get('reason')}" if ret else None)
    if eco == "maven":
        g, a = name.split(":", 1)
        xml = get(f"https://repo1.maven.org/maven2/{g.replace('.', '/')}/{a}/maven-metadata.xml").decode()
        return stable(re.findall(r"<version>([^<]+)</version>", xml)), None
    raise ValueError(f"unknown ecosystem {eco}")


def kev():
    with KEV_LOCK:
        return _kev()


def _kev():
    path = os.path.join(CACHE, "kev.json")
    if not os.path.exists(path) or time.time() - os.path.getmtime(path) > 86400:
        os.makedirs(CACHE, exist_ok=True)
        d = get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=30)
        with open(path + ".tmp", "w") as f:
            json.dump([v["cveID"] for v in d["vulnerabilities"]], f)
        os.replace(path + ".tmp", path)
    with open(path) as f:
        return set(json.load(f))


def osv(eco, name, ver):
    body = {"package": {"name": name, "ecosystem": OSV_ECO[eco]}}
    if ver:
        body["version"] = ver.lstrip("v") if eco != "go" else ver
    return get("https://api.osv.dev/v1/query", body).get("vulns", [])


def check(spec):
    eco, _, rest = spec.partition(":")
    eco = eco.lower()
    if eco not in OSV_ECO or not rest:
        return [f"✗ {spec}: use <ecosystem>:<name>[@version], ecosystems: {' '.join(OSV_ECO)}"], True
    name, ver = (rest.rsplit("@", 1) + [None])[:2] if "@" in rest[1:] else (rest, None)
    out, bad = [], False
    try:
        latest, dep = registry(eco, name, ver)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return [f"✗ {eco}:{name} DOES NOT EXIST in the registry. Possible hallucinated or typosquatted name. Do not add."], True
        return [f"? {eco}:{name}: registry error {e.code}"], True
    line = f"{eco}:{name}@{ver or '(none)'}  latest={latest}"
    if ver and latest and ver.lstrip("v") != str(latest).lstrip("v"):
        line += "  (outdated; prefer latest stable)"
    out.append(line)
    if dep:
        bad = True; out.append(f"  ✗ deprecated/abandoned: {dep}")
    # no version given = what an install would fetch: check the latest stable
    vulns = osv(eco, name, ver or (latest if latest else None))
    if vulns:
        bad = True
        exploited = set()
        try:
            k = kev()
            exploited = {a for v in vulns for a in v.get("aliases", []) + [v["id"]] if a in k}
        except Exception:
            pass
        mal = [v["id"] for v in vulns if v["id"].startswith("MAL-")]
        if mal:
            out.append(f"  ✗ MALICIOUS PACKAGE reports: {', '.join(mal)}. Never install.")
        ids, seen = [], set()
        for v in vulns:
            cves = [a for a in v.get("aliases", []) if a.startswith("CVE")]
            if v["id"].startswith("MAL-") or (cves and seen.issuperset(cves)):
                continue
            seen.update(cves)
            ids.append(v["id"] + ("/" + ",".join(cves) if cves else ""))
        if ids:
            scope = f"version {ver}" if ver else f"latest {latest}"
            out.append(f"  ✗ {len(ids)} known vulns affect {scope}: {'; '.join(ids[:8])}{' …' if len(ids) > 8 else ''}")
        if exploited:
            out.append(f"  ‼ ACTIVELY EXPLOITED (CISA KEV): {', '.join(sorted(exploited))}. Upgrade immediately.")
    else:
        out.append("  ✓ no known vulnerabilities in OSV" + ("" if ver else f" (latest {latest})"))
    return out, bad


def eol(product, version):
    d = get(f"https://endoflife.date/api/{q(product)}.json")
    for c in d:
        if version == str(c["cycle"]) or version.startswith(str(c["cycle"]) + "."):
            e = c.get("eol")
            dead = e is True or (isinstance(e, str) and e <= time.strftime("%Y-%m-%d"))
            sign = "✗ END-OF-LIFE" if dead else "✓ supported"
            return [f"{product} {version}: {sign} (eol={e}, latest in cycle={c.get('latest')}, newest cycle={d[0]['cycle']})"], dead
    return [f"? {product} {version}: cycle not found (newest cycle={d[0]['cycle']})"], False


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__); return 2
    try:
        if argv[0] == "--eol":
            lines, bad = eol(argv[1], argv[2])
            print("\n".join(lines)); return 1 if bad else 0
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(check, argv))
        for lines, _ in results:
            print("\n".join(lines))
        return 1 if any(b for _, b in results) else 0
    except (urllib.error.URLError, TimeoutError, IndexError, KeyError) as e:
        print(f"? lookup failed ({e}). Offline? Fall back to the rules in domains/dependency-freshness.md")
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
