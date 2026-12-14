# SSRF and outbound requests

Scope: any server-side code that fetches a URL, or connects to a host, that is fully or partly influenced by untrusted input. Covers webhooks, link previews, image fetchers, importers, PDF and HTML renderers, OAuth/OIDC discovery, XML/JSON-schema `$ref`, and integrations.

## TL;DR rules
- **SSRF-01** Avoid fetching user-supplied URLs at all where possible. Prefer an **allow-list of destinations** (exact hosts, schemes, ports, path prefixes) configured server-side.
- **SSRF-02** If arbitrary internet URLs are a feature, block private, loopback, link-local, multicast, reserved and metadata ranges for **IPv4 and IPv6**, on **every resolved address**.
- **SSRF-03** **Resolve once, validate the IP, then connect to that exact IP** (pin it) with the original Host/SNI. This defeats DNS rebinding and TOCTOU.
- **SSRF-04** Disable automatic redirects, or re-validate every hop with the same checks and cap the hops (≤ 3).
- **SSRF-05** Allow only `https` (and `http` if needed). Block `file:`, `gopher:`, `dict:`, `ftp:`, `ldap:`, `jar:`, `netdoc:`, `php://` and `data:`.
- **SSRF-06** Parse URLs with **one** standards-compliant parser (WHATWG URL) and use the parsed components to make the request. Never validate with one parser and fetch with another.
- **SSRF-07** Canonicalise IPs before checks. Decimal, octal, hex, short forms (`127.1`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), NAT64 and zone IDs must all be normalised by an IP library.
- **SSRF-08** Route outbound fetches through an **egress proxy** (Smokescreen-style) or a dedicated network segment with deny-by-default firewall rules. Do not rely on app checks alone.
- **SSRF-09** Cloud: enforce **IMDSv2** (token-required, hop limit 1) on AWS; require `Metadata-Flavor`/`Metadata` headers on GCP/Azure; block `169.254.169.254`, `fd00:ec2::254` and `metadata.google.internal` from app egress.
- **SSRF-10** Harden headless browsers and renderers (HTML→PDF, SVG, Office): no network, or proxy-only, and block `file://`.
- **SSRF-11** Return generic errors and do not echo fetched content, timing or status codes for failed internal targets (blind-SSRF oracles).
- **SSRF-12** Apply timeouts (connect + total), maximum response size, allowed content types, and no credentials or ambient auth headers on user-directed fetches.
- **SSRF-13** Give the fetching service least privilege: no IAM role, no access to internal admin APIs, separate from the core network.
- **SSRF-14** Validate server-side URLs that come from config, DB records or third-party API responses too (second-order SSRF).
- **SSRF-15** Log outbound destinations (host, resolved IP, decision) for detection.

## Don't / Do
| ID | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| SSRF-01 | `requests.get(request.args["url"])` | Look up the destination from an allow-list map, or validate with SSRF-02..07 and fetch through the egress proxy | CWE-918 · ASVS 5.0 V1.3.6 · A01:2025 · API7:2023 |
| SSRF-01 | Allow-list via `url.startswith("https://api.partner.com")` (`https://api.partner.com.evil.io`, `@` userinfo tricks) | Parse it; compare `scheme`, `hostname` (exact) and `port` against the allow-list; reject userinfo | CWE-918, CWE-20 · ASVS 5.0 V13.2.4, V13.2.5 |
| SSRF-02 | Deny-list `localhost`, `127.0.0.1` strings | IP-range checks on resolved addresses with an IP library (`ipaddress.is_global`, Go `netip`) | CWE-918 |
| SSRF-03 | Validate DNS, then let the HTTP client resolve again (rebinding) | Custom resolver or dialer that validates at connect time (Go `Dialer.Control`, an `agent` `lookup` hook, a Python `HTTPAdapter`) | CWE-367, CWE-350 |
| SSRF-04 | `follow_redirects=True` | Redirects off; if needed, follow manually and validate each `Location` | CWE-918 · ASVS 5.0 V15.3.2 |
| SSRF-05 | `urllib.urlopen(user)` (supports `file:`), `curl` with all protocols | Scheme allow-list; `CURLOPT_PROTOCOLS_STR="https"`; `CURLOPT_REDIR_PROTOCOLS_STR="https"` | CWE-918 |
| SSRF-06 | Validate with a regex and fetch with the library | Parse once (WHATWG), reject anything ambiguous: backslashes, whitespace, control characters, mixed encodings | CWE-436 · ASVS 5.0 V1.5.3 |
| SSRF-09 | IMDSv1 allowed; app role has `*` permissions | `HttpTokens=required`, `HttpPutResponseHopLimit=1`; least-privilege roles; block the metadata IP in egress rules | CWE-918, CWE-250 |
| SSRF-12 | Unlimited download into memory | Connect timeout 3 s, total 10 s, max 5–10 MB stream, content-type allow-list | CWE-400 · API4:2023 |
| SSRF-12 | Forward the user's cookies or `Authorization` to the target | Fresh client with no ambient credentials | CWE-441 |
| SSRF-14 | Trust `next_url`, `avatar_url` or webhook URLs returned by partners | Apply the same validation to every outbound URL | API10:2023 |

## Ranges to block (SSRF-02)
| IPv4 | IPv6 |
|---|---|
| `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32` | `::/128`, `::1/128`, `::ffff:0:0/96` (check the embedded v4), `64:ff9b::/96` and `64:ff9b:1::/48` (NAT64), `100::/64`, `2001:db8::/32`, `fc00::/7` (incl. `fd00:ec2::254`), `fe80::/10`, `ff00::/8`, `2002::/16` (6to4: check the embedded v4) |

Easiest correct check: allow only if the address is **globally routable**. Use `ipaddress.ip_address(a).is_global` in Python (after unwrapping `ipv4_mapped`), or `netip.Addr` with `IsGlobalUnicast() && !IsPrivate()` plus explicit blocks in Go, and keep your own list for metadata and CGNAT.

## Pinned, validated fetch (SSRF-02/03/07)
```go
// Validate at dial time: covers DNS rebinding, redirects, IPv6 and odd IP notations
dialer := &net.Dialer{Timeout: 3 * time.Second,
  Control: func(network, address string, _ syscall.RawConn) error {
    host, _, err := net.SplitHostPort(address)
    if err != nil { return err }
    ip, err := netip.ParseAddr(host)
    if err != nil { return err }
    ip = ip.Unmap()
    if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || blocked(ip) {
      return errors.New("destination not allowed")
    }
    return nil
  }}
client := &http.Client{Timeout: 10 * time.Second,
  Transport: &http.Transport{DialContext: dialer.DialContext, Proxy: nil},
  CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
```
Python: use a vetted library (for example `advocate`-style adapters) or a custom `HTTPAdapter` that resolves, validates and connects to the IP while preserving SNI and Host. Node: pass an `http.Agent` with a `lookup` function that validates every resolved address (`dns.lookup` with `all: true`).

## Egress architecture (SSRF-08/13)
- Run user-directed fetches in a **separate worker** whose only egress is an **egress proxy** that enforces the IP and host policy and logs every request.
- Default-deny egress in network policy (Kubernetes `NetworkPolicy`, security groups). Allow the proxy only.
- Internal services still **authenticate** every request (mTLS or service tokens), so a successful SSRF is not automatic admin access.
- Block the metadata endpoints at the node level (iptables, or CNI policy for `169.254.169.254`) for pods that do not need them, and use workload identity instead.

## Common SSRF entry points to review
- Webhook registration and delivery (→ API-15). Validate at registration **and** at delivery time.
- URL preview, unfurl, avatar or image-from-URL, RSS import, "import from URL".
- PDF/HTML renderers, SVG and XML with external entities (XXE → SSRF), XSLT `document()`.
- OIDC discovery or `jku`/`x5u` in JWTs (→ SESS-06), SAML metadata URLs, JSON Schema `$ref` resolution.
- Proxy-style endpoints (`/proxy?url=`), server-side `fetch` in SSR frameworks (Next.js image optimizer `remotePatterns`), GraphQL resolvers that fetch.
- Headers used to build upstream URLs: `Host`, `X-Forwarded-Host`, `X-Original-URL` (→ ASVS 5.0 V4.1.3).

## References
- [../vendor/owasp-cheatsheets/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Secure_Cloud_Architecture_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Secure_Cloud_Architecture_Cheat_Sheet.md), [Network_Segmentation_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Network_Segmentation_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md](../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md) (V1.3.6), [0x22-V13-Configuration.md](../vendor/owasp-asvs-5.0/5.0/en/0x22-V13-Configuration.md) (V13.2.4–V13.2.5)
- [../vendor/owasp-top10/2025/docs/en/A01_2025-Broken_Access_Control.md](../vendor/owasp-top10/2025/docs/en/A01_2025-Broken_Access_Control.md) (SSRF is merged into A01 in 2025)
- [../vendor/owasp-api-top10-2023/editions/2023/en/0xa7-server-side-request-forgery.md](../vendor/owasp-api-top10-2023/editions/2023/en/0xa7-server-side-request-forgery.md)
- AWS IMDSv2: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html · IANA special-purpose registries: https://www.iana.org/assignments/iana-ipv4-special-registry/ and https://www.iana.org/assignments/iana-ipv6-special-registry/
