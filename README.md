<div align="center">

# SSRF-Pivot

**Post-detection SSRF impact assessment: an evidence-backed map of what a confirmed fetch parameter can reach and how its URL filter behaves.**

[![build](https://github.com/BegdeBekir/SSRF-Pivot/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/SSRF-Pivot/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/SSRF-Pivot?label=release&color=orange)](https://github.com/BegdeBekir/SSRF-Pivot/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

SSRF-Pivot starts where SSRF detection stops. For one fetch parameter that you already know or suspect is
vulnerable, it **proves the outbound fetch** with Burp Collaborator, **learns how the application reports** a successful
fetch, a refused connection and an unresolvable host, and then builds a **reachability map** of internal targets
(loopback services, the cloud instance-metadata address, RFC 1918 gateways and your own internal host names): each one
**REACHABLE / CLOSED / FILTERED / UNKNOWN**, with the request and response as evidence. For every address the
application's URL filter refuses, it checks whether **equivalent spellings of the same address** (decimal, hex, octal,
short form, IPv4-mapped IPv6, and optionally a redirect through your own redirector) are treated differently.

## Features

- **Step 0, proof first**: a Collaborator payload must produce an interaction (**CONFIRMED-OUTBOUND**); otherwise the assessment stops as **UNVERIFIABLE** and nothing else is sent.
- **Response oracle**: three baselines (the confirmed Collaborator URL, a closed port on the same external host, an `.invalid` host) teach SSRF-Pivot the application's own success / refused / unresolvable / filtered responses (status, body similarity with the echoed target removed, timing). Applications that answer the same way for success and failure are reported as **blind** instead of guessed.
- **Reachability map** over a short, editable target list: **REACHABLE** (reproduced once before it is reported), **CLOSED**, **FILTERED** (application filter or network timeout, told apart), **UNKNOWN**.
- **Filter consistency**: refused addresses are retried in six equivalent IPv4 notations (and through your redirector, if set); a spelling that gets through is an **inconsistent filter**, and the working spelling is applied to the other refused targets of that address.
- **Precise issues**: High when an internal or metadata target is REACHABLE (CERTAIN when the response carries a service signature such as Redis or metadata credentials), Medium for an inconsistent filter, Info for the map itself.
- **Query, form and JSON parameters**: URL-like values in the query string, an `application/x-www-form-urlencoded` body or a JSON body (top-level or nested string values) are offered; the request is replayed with its own method and body, only that value replaced (JSON stays valid, Content-Length is recomputed).
- **Safe by design**: explicit context-menu action only; the targets the application is made to fetch are plain `http(s)` GET URLs (no bodies, no gopher/dict/file sent to internal services); request budget and delay; scope-respecting. Each probe resends the original request once, so use it on idempotent fetch endpoints (previews, imports, webhook tests).
- **Nothing fails silently**: a skipped phase (invalid redirector template, target lines that are not URLs, exhausted budget) is a row in the results; Collaborator, classification and issue errors are logged with the target, parameter and phase and counted in the tab. Without Collaborator the tab shows a warning banner and the action is disabled instead of running half an assessment.
- Results table with all evidence per row (probe, baselines, refused original), HTML / Markdown report export, results saved in the project.

## Compared with similar extensions

Collaborator Everywhere, SSRF-King, the old SSRF Hunter and Burp Scanner's own SSRF checks **detect** that a server makes an outbound request (an out-of-band interaction) or spray payloads across all requests. None of them answers the questions that follow a confirmed SSRF and decide its severity:

- **What can the server reach?** SSRF-Pivot builds a per-target reachability map (REACHABLE / CLOSED / FILTERED / UNKNOWN) with the evidence for each verdict.
- **How does this application report a fetch?** It learns the application's own success / refused / unresolvable / filtered responses from baselines instead of matching fixed error strings, and refuses to guess when the application is blind.
- **Is the URL filter sound?** It tests equivalent notations of every refused address (and redirects through your own redirector) and reports an inconsistent filter only when a spelling of the same address gets through.

SSRF-Pivot does no bulk discovery or blind spraying; it is meant to be run on the one parameter you are writing up.

## How it works

1. **Step 0** — the parameter is set to `http://<collaborator>/`; SSRF-Pivot waits up to *Collaborator wait* seconds for the interaction; one shared poller asks Collaborator at most every 3 seconds for all running assessments together.
2. **Step 1** — baselines: the confirmed fetch (success), `http://<collaborator>:1/` (closed port), `http://<random>.invalid/` (unresolvable). A baseline that itself looks like a policy refusal becomes a filter signature.
3. **Step 2** — every target is probed and classified against the baselines:

| Verdict | Meaning |
|---|---|
| **REACHABLE** | Same response as the successful fetch, or a 2xx unlike every error baseline; reproduced on a repeat. |
| **CLOSED** | Same response as the closed-port baseline: the request left the application and the connection was refused. |
| **FILTERED (app filter)** | The application refused the URL (403 or "not allowed"-style response, or the same response as an earlier refusal). |
| **FILTERED** (timeout) | No answer within the learned timeout: dropped on the network. |
| **UNKNOWN** | Unresolvable-host response, an unrecognised error, or a blind oracle. |

4. **Step 3** — for each address refused by the application filter, equivalent notations are tried until one passes (**FILTER BYPASS**) or all are refused (**FILTER CONSISTENT**).

## Installation

### Prebuilt JAR (recommended)

1. Download **`SSRF-Pivot.jar`** from the [latest release](https://github.com/BegdeBekir/SSRF-Pivot/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **SSRF-Pivot** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Find (or suspect) a server-side fetch parameter, e.g. `GET /preview?url=https://example.com/`, a form field `url=` or a JSON value `{"source":{"url":"https://example.com/"}}` (Burp Suite Professional is required: Step 0 uses Collaborator). Every probe resends that request once with only the value changed, so prefer idempotent fetch endpoints.
2. Optionally edit the **Targets** list and add **Internal host names** you have seen (JavaScript, headers, error messages) in the **SSRF-Pivot** tab.
3. Right-click the request → **SSRF-Pivot: assess this fetch parameter (name)** — `(name, form body)` / `(name, JSON body)` for body parameters (select the value in a message editor to pick it directly).
4. Read the map in the SSRF-Pivot tab. Red rows are internal targets the server reached; orange rows are filter bypasses; green rows are addresses the filter refused in every spelling. Export the report for the write-up.

## Settings

- **Targets** — http(s) URLs, one per line (default: loopback on 80 / 8080 / 6379 / 9200, `169.254.169.254`, `10.0.0.1`, `172.16.0.1`, `192.168.0.1`, `192.168.1.1`). **Default targets** restores the list.
- **Internal host names** — extra targets (`http://name/`), also treated as internal for severity.
- **Collaborator wait (s)** — how long Step 0 polls for the interaction (default 10).
- **Delay between requests (ms)** (default 100) and **Request budget per assessment** (default 150).
- **Redirector template** — optional URL of a redirector you control, with `{target}` for the URL-encoded target; used only for refused addresses. A template without `{target}` or that is not an absolute http(s) URL is flagged in red next to the field, and an assessment reports the redirector phase as **SKIPPED**. Target and host-name lines that are not valid are flagged the same way and listed as skipped in the results.
- **Only assess in-scope requests** (default on), **Report findings as Burp issues** (default on).

Requires Burp Suite Professional (Collaborator and scanner issues). When Collaborator is unavailable (Community, or Collaborator disabled in Settings > Project > Collaborator) the tab shows a warning banner with a **Retry** button and the assess action is disabled. The tab also shows a failure counter; details are in Extensions > Errors.

SSRF-Pivot is deliberately a manual tool, not an active scan check: Burp Scanner already detects SSRF out of band, and the mapping step points the server at many internal and metadata addresses, which must only happen on the parameter you choose.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| SSRF reaches the instance-metadata service | High |
| SSRF reaches an internal service | High |
| SSRF URL filter is inconsistent | Medium |
| SSRF reachability map | Information |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| SSRF-Pivot tab and context-menu actions | ✅ | ✅ |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/SSRF-Pivot.jar`.

```bash
git clone https://github.com/BegdeBekir/SSRF-Pivot.git
cd SSRF-Pivot
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/SSRF-Pivot.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.ssrfpivot` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/SSRF-Pivot/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/ssrfpivot/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map what exists behind a 401/403 and find children where access control is missing |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Second-order sink mapper: where stored input resurfaces, for stored XSS and CSV injection |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| **SSRF-Pivot** (this one) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Mass assignment proven by read-back; data exposure judged against the app's client code |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit the stored upload: who can read it, guessable names, serving headers, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
