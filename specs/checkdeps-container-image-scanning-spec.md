# CheckDeps Specification — Container Image Vulnerability Scanning

## 1. Purpose

CheckDeps currently answers one question: *which vulnerable packages does this project's dependency graph resolve to?*

A project that ships as containers runs far more than its dependency graph. A Spring Boot service with zero vulnerable Maven artifacts still runs on a JRE, an OS userland (glibc, openssl, zlib, curl, krb5, …), and often helper binaries the project never chose (`gosu`, the copy of `npm` bundled in `node` images, `pebble` in Ubuntu-based images). In practice that is where most critical and high findings come from.

This specification adds **container image scanning** to CheckDeps:

- discover the images a project builds and runs, from `docker-compose*.yml` files and Dockerfiles;
- scan each image with an installed container scanner (Docker Scout, Trivy or Grype);
- normalize the results into the CheckDeps severity model, table output, list output and JSON output;
- explain *where* each finding comes from (base image OS package, bundled tool, application dependency) and whether a fix exists;
- optionally, point to the remediation: a newer local pull, a newer tag in the same track, or a base image that has reached end of life.

Container scanning follows CheckDeps' existing rules. It only runs read-only inspection commands. It never installs, builds, pushes or changes anything. A missing tool produces actionable help instead of a dead end.

---

## 2. Background — the workflow this automates

This feature automates a manual review that was done by hand on a real project (interLoop: nine Compose services). The steps were:

1. List the images: `docker compose config --images`, plus every `FROM` line in every Dockerfile.
2. Find a scanner: `trivy` and `grype` were absent, and `docker scout` was available.
3. Scan each image: `docker scout cves <image> --format sarif --output <file>`.
4. Aggregate per image: count findings by severity, and count how many have a fix.
5. Group the critical/high findings by package to find the root causes. For example, a single `pkg:golang/stdlib@1.18.2` inside `/usr/local/bin/gosu` was 76 of one image's findings.
6. Attribute each finding by its file location. In the frontend image, about half the findings were in `/usr/local/lib/node_modules/npm`, which is npm bundled with the Node base image and not the application.
7. Check freshness: re-pulling `cgr.dev/chainguard/minio:latest` brought that image from 7 high findings to 4.
8. Check upgrade candidates: `docker buildx imagetools inspect <repo>:<tag>` for newer tags, then scan the candidates (for example, `nginx:1.30-alpine` against `nginx:1.30-alpine-slim`).
9. Rescan after the changes.

The review also turned up pitfalls that the implementation must handle (sections 13–16):

- Scout reports packages from **overwritten lower layers**. After `gosu` was replaced with a rebuilt binary, the scan still counted 37 findings from the old one, which the container can never execute.
- Scout's SARIF output contains non-ASCII bytes. Reading it with the Windows default code page (cp1252) crashes.
- Scout rule IDs carry suffixes (`CVE-2026-1965_1`, `CVE-2026-1965_2`) that must be collapsed into one advisory.
- Images behind a Compose **profile** (for example, `profiles: ["e2e"]`) are only listed when that profile is active.
- A running container can be on an older image than the local tag (`docker pull` does not recreate containers).

---

## 3. Core Principles

### 3.1 Opt-in

Container scanning needs a container engine, can take minutes, and may contact registries. It never runs as part of a plain `checkdeps` invocation; it runs only when requested (section 5).

### 3.2 Delegate matching, own the presentation

CheckDeps does **not** implement distro vulnerability matching. Debian, Ubuntu, Alpine, Wolfi and RHEL advisories depend on distro version ordering (dpkg, apk, rpm) and on backported fixes. CheckDeps' current version comparison (PEP 440 and plain numeric) cannot evaluate these correctly. Dedicated scanners can.

CheckDeps asks a scanner for its findings, the same way it asks Maven for a dependency tree. It then normalizes, deduplicates, attributes, filters and reports those findings in its own consistent format.

> The resolver principle applied to images: the scanner knows how to match distro packages; CheckDeps knows how to explain the result.

### 3.3 Read-only, always

Allowed: `docker compose config`, `docker image inspect`, `docker inspect`, `docker history`, `docker buildx imagetools inspect`, `docker scout cves|sbom`, `trivy image`, `grype`.

Never: `docker build`, `docker compose build|up|pull`, `docker pull` (except with the explicit `--pull-images` flag, section 5), `docker run`, `docker rm`, `docker push`, `docker login`.

### 3.4 Nothing is fatal by default

A missing engine, a missing scanner, an image that has not been built, or a scanner that crashes on one image each produce one warning for that image. Manifest scanning and other images are unaffected. Strict mode (section 5.3) reverses this for CI.

### 3.5 Facts, not guesses

A finding is reported with the facts the scanner gave: package, installed version, fixed version or "no fix", and file location. CheckDeps never invents a fixed version, a base image, or an upgrade tag. When it cannot verify something, it says "Unknown".

---

## 4. Scope

### In scope

- Images referenced by Compose files (`image:` and `build:` services), including services behind profiles.
- Base images in Dockerfiles (`FROM` lines), with multi-stage awareness.
- Images named explicitly on the command line.
- Scanners: Docker Scout, Trivy and Grype, through a scanner registry (section 8).
- Severity filtering, fail flags and all three output formats (`table`, `list`, `json`).
- Freshness, upgrade-candidate and end-of-life hints (section 15), each behind its own flag.

### Out of scope (see section 25, Non-Goals)

- Kubernetes manifests, Helm charts, Podman-specific features (Podman works only where it emulates the Docker CLI).
- Fixing images (rewriting Dockerfiles or bumping tags).
- Matching distro packages against OSV directly.

---

## 5. Command-Line Interface

### 5.1 New flags

| Flag | Description |
|---|---|
| `--containers` | In addition to manifests, discover and scan container images in the scanned directories |
| `--containers-only` | Scan container images only; skip manifest resolution |
| `--image REF` | Scan this image reference; repeatable; implies `--containers-only` unless `--containers` is also given |
| `--compose-file FILE` | Use this Compose file instead of discovering them; repeatable (passed as `-f` in order) |
| `--compose-profile NAME` | Activate this profile when reading Compose; repeatable; `*` for all profiles (default: `*`) |
| `--scanner NAME` | `auto` (default), `scout`, `trivy` or `grype` |
| `--include-build-stages` | Also scan builder stages and base images of multi-stage builds (default: final stages only) |
| `--fixable-only` | Report only findings for which the scanner names a fixed version |
| `--show-shadowed` | Also report findings in files overwritten by a later layer (section 13) |
| `--check-freshness` | Compare each local image with the registry digest for its tag; report newer published images and containers running an outdated image |
| `--suggest-tags` | Look for newer tags in the same track and scan them for comparison (section 15.2); slow, contacts registries |
| `--check-eol` | Report base images whose product line has reached end of life (section 15.3) |
| `--pull-images` | Allow `docker pull` of images that are not present locally; the only write operation, and opt-in |
| `--image-timeout SECONDS` | Time budget for scanning one image (default: 600) |

### 5.2 Existing flags that apply

| Flag | Behaviour for images |
|---|---|
| `--min-severity` | Filters image findings exactly as for dependencies |
| `--fail-on-vuln` | Counts image findings at or above `--min-severity` |
| `--format table|list|json` | All three formats include images (section 17) |
| `--verbose` | Shows the discovery result, the scanner command, its version and its raw error output |
| `--offline` | Passed to scanners that support it (Trivy `--offline-scan --skip-db-update`); scanners that need the network (Scout) are reported as unavailable |
| `-r`, `--recurse` | Discovers Compose files and Dockerfiles in subdirectories as well |
| `--clear-cache` | Also clears the image result cache |

### 5.3 New strict flag

| Flag | Description |
|---|---|
| `--require-container-scan` | Exit 1 when container scanning was requested but no scanner could run, or any discovered image could not be scanned |

### 5.4 Examples

```bash
# Everything: dependencies and the images the project builds and runs
checkdeps --containers C:\projects\interloop

# Only images, only what matters, only what can be fixed today
checkdeps --containers-only --min-severity HIGH --fixable-only

# One image, with Trivy
checkdeps --image cgr.dev/chainguard/minio:latest --scanner trivy

# CI gate
checkdeps --containers --min-severity CRITICAL --fail-on-vuln --require-container-scan --format json

# Remediation research: is there a newer pull, a better tag, an EOL base?
checkdeps --containers-only --check-freshness --suggest-tags --check-eol
```

---

## 6. Architecture

```text
            ┌──────────────────────┐
            │  Image discovery     │  compose / dockerfile / explicit
            └─────────┬────────────┘
                      │ ImageTarget[]
            ┌─────────▼────────────┐
            │  Local image check   │  docker image inspect (id, digest, created)
            └─────────┬────────────┘
                      │
            ┌─────────▼────────────┐
            │  Scanner selection   │  scanner registry, like resolver registry
            └─────────┬────────────┘
                      │ ScannerRun per image
            ┌─────────▼────────────┐
            │  Normalize           │  SARIF / Trivy JSON / Grype JSON → ImageFinding
            └─────────┬────────────┘
                      │
            ┌─────────▼────────────┐
            │  Post-process        │  dedupe, shadowed, attribution, filters
            └─────────┬────────────┘
                      │
            ┌─────────▼────────────┐
            │  Hints (opt-in)      │  freshness, tag candidates, EOL
            └─────────┬────────────┘
                      │
            ┌─────────▼────────────┐
            │  Report              │  existing table / list / json pipeline
            └──────────────────────┘
```

The implementation follows the module conventions already in `checkdeps.py`: dataclasses for models, a registry of profiles instead of `if/elif` chains, `run_tool()` for every child process, `redact_secrets()` for every logged line, and `TOOLS`/`install_advice()` for missing-tool help. It may stay in the single module, or start a package split if that has been agreed separately; this spec does not require either.

---

## 7. Image Discovery

### 7.1 The `ImageTarget` model

```python
@dataclass
class ImageTarget:
    reference: str                 # e.g. "nginx:1.30-alpine-slim", "interloop-backend-api"
    origin: str                    # "compose" | "dockerfile" | "explicit"
    source_file: str               # compose file or Dockerfile that named it
    line: int | None = None
    service: str | None = None     # compose service name
    role: str = "runtime"          # "runtime" | "built" | "base" | "build-stage"
    stage: str | None = None       # Dockerfile stage name (AS ...)
    profiles: tuple = ()           # compose profiles the service belongs to
    built_from: str | None = None  # for role=built: the Dockerfile's final FROM
    also_named_by: list = field(default_factory=list)
```

Targets are deduplicated by `reference`. Later sightings go into `also_named_by`, the same way `Dependency.also_used_by` works.

### 7.2 Compose

**Discovery.** In each scanned directory, look for `compose.yaml`, `compose.yml`, `docker-compose.yaml` and `docker-compose.yml`, plus `docker-compose.*.yml` override and variant files. `--compose-file` replaces discovery.

Variant files (for example, `docker-compose.sonar.yml`) are separate projects, not overrides. Each one is read on its own unless `--compose-file` combines them explicitly.

**Reading.** Prefer the engine's own interpretation, which resolves `.env` interpolation, `extends`, overrides and profiles:

```text
docker compose -f <file> [--profile <p>]... config --format json
```

Default to `--profile "*"` so that services behind profiles (such as an `e2e` identity provider) are included. Each service becomes a target:

| Service has | Target |
|---|---|
| `image:` only | `role=runtime`, `reference=image` |
| `build:` (with or without `image:`) | `role=built`; the reference is `image:` if set, otherwise Compose's default name `<project>-<service>` (taken from the JSON `name` field) |

For `build:` services, also parse the referenced Dockerfile (`build.context` + `build.dockerfile`, honouring `build.target`) to fill `built_from` and to discover base images (section 7.3).

**Fallback.** If `docker` or `docker compose` is unavailable, parse the YAML statically. Report that variable interpolation (`${VAR:-default}`) was applied from the `.env` file next to the Compose file only, and that unresolved variables leave the reference indeterminate, as an *Unresolved image* rather than a guess. Add YAML parsing as a new pinned dependency (for example `PyYAML==<exact>`), consistent with the project's exact-pin policy, or make it optional with a clear warning when it is absent.

### 7.3 Dockerfiles

Discover `Dockerfile`, `Dockerfile.*`, `*.Dockerfile` and `Containerfile` in the scanned directories (`-r` walks subdirectories with the existing skip list).

Parse `FROM` instructions:

```text
FROM [--platform=<p>] <image>[:<tag>|@<digest>] [AS <name>]
```

Rules:

- Join line continuations (`\`) and ignore comments, the same as the requirements parser does.
- Substitute global `ARG` values declared **before** the first `FROM` (`ARG NODE_VERSION=24` then `FROM node:${NODE_VERSION}-alpine`). An `ARG` without a default leaves the reference unresolved.
- A `FROM` that names an earlier stage (`FROM builder`) is a stage reference, not an image.
- `FROM scratch` is not an image.
- The **last** stage, or `build.target` when Compose sets it, is the shipped stage. Its base image gets `role=base`. Bases of other stages get `role=build-stage`, which is reported but not scanned unless `--include-build-stages` is given.

Base images are scanned in their own right only when no built image exists for that Dockerfile. When the built image exists, scanning it already covers its base, and the base is listed as context (for attribution, section 14) rather than scanned twice.

### 7.4 Explicit images

`--image REF` adds `ImageTarget(origin="explicit", role="runtime")`. Explicit images are always scanned, whatever their role.

### 7.5 Discovery output

With `--verbose`, print the discovery result before scanning:

```text
  Containers: C:\projects\interloop
    compose: docker-compose.yml (project "interloop", profiles: *)
      9 services → 9 images (5 built, 4 pulled)
    dockerfiles: 6
      build-only bases (not scanned): maven:3.9-eclipse-temurin-21, golang:1.27-alpine
```

---

## 8. Scanner Registry

### 8.1 Profile

Each scanner is registered once, the same way `ResolverProfile` registers resolvers:

```python
@dataclass
class ScannerProfile:
    id: str                    # "scout" | "trivy" | "grype"
    display_name: str
    tool_id: str               # key into TOOLS for install help
    detect: Callable           # -> ToolCommand | None (+ version)
    command: Callable          # (ImageTarget, ScanOptions, out_path) -> argv
    parse: Callable            # (raw bytes) -> list[ImageFinding]
    supports_offline: bool
    supports_remote: bool      # can scan without the image being local
    min_version: str | None
```

### 8.2 Selection (`--scanner auto`)

Use the first scanner that is installed and usable, in this order:

1. **Trivy**. It scans locally with a downloadable database, supports `--offline`, sends no image content to a vendor, and applies layer whiteouts, so it reports the effective filesystem.
2. **Grype**. It also scans locally.
3. **Docker Scout**. It is bundled with Docker Desktop and so is often the only one present. Its matching runs in Docker's backend and it reports shadowed files (section 13).

An explicit `--scanner` that is not installed is a missing-tool case (section 9). There is no silent fallback to another scanner, because the user asked for that one.

The selected scanner, its version and its database age (when the scanner reports it) are shown in the image section header and in JSON.

### 8.3 Commands

These run as argument lists, without a shell, through `run_tool()`, with output written to a temporary file that is removed afterwards:

| Scanner | Command |
|---|---|
| Scout | `docker scout cves <ref> --format sarif --output <tmp>` |
| Trivy | `trivy image --format json --output <tmp> --scanners vuln [--offline-scan --skip-db-update] <ref>` |
| Grype | `grype <ref> -o json --file <tmp>` |

Local images take precedence. A reference that is not present locally is scanned remotely only when the scanner supports it (`registry://<ref>` for Scout, `--image-src remote` for Trivy, `registry:<ref>` for Grype); otherwise it is reported as *not available locally*. With `--pull-images`, CheckDeps runs `docker pull <ref>` first instead.

A **built** image that does not exist locally (`interloop-backend-api` before the first `docker compose build`) is never built. It is reported with the advice `docker compose build <service>`.

### 8.4 Usability checks

- **Engine.** `docker version --format '{{.Server.Version}}'` must succeed. If the daemon is not running, give one message for the whole scan ("Docker is installed but the engine is not running — start Docker Desktop"), not one per image.
- **Scout.** `docker scout version`. When Scout is installed but not signed in, it fails with an authentication error. Classify that as `TOOL_EXECUTION_FAILED` with the advice `docker login`.
- **Trivy.** A first run downloads its database, so report "Trivy is downloading its vulnerability database (first run)" rather than appearing to hang.

---

## 9. Missing-Tool Help

Add `TOOLS` entries for `docker` (engine and CLI), `docker-scout`, `trivy` and `grype`, with `purpose`, `homepage`, `installers` and `generic_command`, like the existing entries.

Install commands follow the existing registry rule: **each command must be checked against the tool's official installation page before it is added.** Where no command has been verified for a package manager, the entry has none and the help points to the homepage. Candidate entries to verify:

| Tool | Homepage | Candidates to verify |
|---|---|---|
| trivy | `https://trivy.dev/latest/getting-started/installation/` | winget, choco, scoop, brew, apt (vendor repo), apk |
| grype | `https://github.com/anchore/grype#installation` | winget, choco, scoop, brew |
| docker-scout | `https://docs.docker.com/scout/install/` | bundled with Docker Desktop; CLI plugin otherwise |
| docker | `https://docs.docker.com/get-docker/` | winget (Docker Desktop), brew cask, distro packages |

Example message, with Windows and no scanner installed:

```text
  Containers: C:\projects\interloop
    warning no container scanner found

    checkdeps uses a container scanner (Trivy, Grype or Docker Scout) to find
    vulnerable OS packages and binaries inside the 9 images this project
    builds and runs.

    Windows detected, winget detected.

    Install Trivy:
      <verified winget command>

    Then rerun:
      checkdeps --containers .

    Dependency manifests were still scanned.
```

---

## 10. Normalized Finding Model

```python
@dataclass
class ImageFinding:
    image: str                    # ImageTarget.reference
    vuln_id: str                  # canonical ID, suffix-free (section 11.1)
    aliases: list
    severity: str                 # CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    cvss_score: float | None
    package: str                  # e.g. "openssl", "golang.org/x/net", "stdlib"
    package_type: str             # deb | apk | rpm | golang | npm | maven | pypi | ...
    purl: str | None
    installed_version: str
    fixed_version: str | None     # None == no fix published
    fix_state: str                # "fixed" | "not_fixed" | "wont_fix" | "unknown"
    locations: list               # file paths inside the image
    layer: str | None             # layer diff id / digest, when the scanner gives it
    origin: str                   # section 14: os-package | bundled-tool | app-dependency | unknown
    shadowed: bool = False        # section 13
    summary: str = ""
    published: str = ""
    scanner: str = ""
```

`ImageFinding` deliberately mirrors `Vulnerability` (`vuln_id`, `summary`, `severity`, `cvss_score`, `aliases`, `published`, `fixed_versions`) so that the severity ordering, colours and `--min-severity` filtering can be reused unchanged.

---

## 11. Scanner Output Normalization

All scanner output is read as **UTF-8**, regardless of the platform's locale encoding. On Windows the default is cp1252, and real Scout SARIF files contain bytes it cannot decode.

### 11.1 Docker Scout (SARIF 2.1.0)

| Field | Source |
|---|---|
| rule | `runs[0].tool.driver.rules[i]` |
| `vuln_id` | `rule.id` with a trailing `_<n>` removed (`CVE-2026-1965_1` → `CVE-2026-1965`) |
| `severity` | `rule.properties.cvssV3_severity`, upper-cased; `UNSPECIFIED` → `UNKNOWN` |
| `cvss_score` | `rule.properties["security-severity"]` as float, when parseable |
| `purl` | `rule.properties.purls[0]` |
| `package`, `package_type`, `installed_version` | parsed from the purl (`pkg:<type>/<namespace>/<name>@<version>?…`), URL-decoded (`%2B` → `+`) |
| `fixed_version` | `rule.properties.fixed_version`; `""` or `"not fixed"` → `None` |
| `locations` | `results[j].locations[*].physicalLocation.artifactLocation.uri`, for every result whose `ruleId == rule.id` |
| `summary` | `rule.help.text`, or the first line of `rule.shortDescription.text` |

When the same `(vuln_id, purl)` appears under several suffixed rules, merge them into one finding and take the union of their locations.

Ignore locations that are package-database bookkeeping rather than real files (`/usr/share/doc/<pkg>/copyright`, `/lib/apk/db/installed`, `/var/lib/dpkg/status`) when choosing a display location. Keep them in JSON.

### 11.2 Trivy (JSON)

`Results[].Vulnerabilities[]` → `VulnerabilityID`, `PkgName`, `InstalledVersion`, `FixedVersion` (empty → `None`), `Severity`, `Status` (`fixed`, `affected`, `will_not_fix`, `fix_deferred`, `end_of_life` → `fix_state`), `PkgPath` (location), `Layer.DiffID` (layer), `PkgIdentifier.PURL`, `CVSS`, `Title`, `PublishedDate`. `Results[].Class` (`os-pkgs`, `lang-pkgs`) and `Type` feed `package_type` and origin (section 14).

### 11.3 Grype (JSON)

`matches[]` → `vulnerability.id`, `vulnerability.severity`, `vulnerability.fix.versions[0]`, `vulnerability.fix.state` (`fixed`, `not-fixed`, `wont-fix`, `unknown`), `vulnerability.cvss[].metrics.baseScore`, `relatedVulnerabilities[].id` (aliases), `artifact.name|version|type|purl`, `artifact.locations[].path`, `artifact.locations[].layerID`.

### 11.4 Contract tests

Each parser has golden-file tests built from real, trimmed scanner output (section 22). A parser must never crash on an unknown field, an unknown severity or a missing optional field. It must instead produce a finding with `UNKNOWN` values and a `--verbose` note.

---

## 12. Deduplication and Counting

- **Within one image**, one finding is one `(vuln_id, package, installed_version)`, with locations merged.
- **Across images**, findings are not merged, because each image is reported on its own. JSON includes a top-level `advisories` index (`vuln_id` → images) so CI can see that one fix clears several images.
- **Per-image summary counts** are by severity, with a separate count of fixable findings:

```text
interloop-nginx     C 0   H 3   M 1   L 0    (fixable: H 3)
```

Counts must match the scanner's own totals for the same image when `--show-shadowed` is on and no filter is set. Acceptance test 24.3 checks this against `docker scout quickview`.

---

## 13. Shadowed Files (overwritten layers)

### 13.1 Problem

A Dockerfile can replace a vulnerable file:

```dockerfile
FROM postgis/postgis:16-3.6
COPY --from=gosu /gosu /usr/local/bin/gosu
```

The old binary still exists in the base layer, but no container can see or run it. Docker Scout still reports it. In the interLoop review, a rebuilt `gosu` (Go 1.27.5) left Scout's count for the image unchanged: 4 critical and 33 high findings still came from the overwritten Go 1.24.6 binary. Without handling this, CheckDeps would tell the user that a fix they had applied did nothing.

### 13.2 Detection

A finding is **shadowed** when every one of its real file locations (bookkeeping paths excluded) is provided by a later layer with different content.

Approach, in order of preference:

1. **Layer-aware scanner data.** If the finding carries a layer ID (Trivy, Grype) and a later layer contains the same path, the finding is shadowed. Trivy applies whiteouts and normally does not report these at all.
2. **SBOM comparison.** If the scanner's SBOM (`docker scout sbom --format json <ref>`) lists the same location twice with different versions of one package or binary (for example `gosu 1.19.0` and a newer `gosu` at `/usr/local/bin/gosu`), the older entry's findings are shadowed.
3. **Filesystem check.** `docker image inspect` plus `docker history` can show which layer last wrote the path. If the newest layer's file is a different package version from the one in the finding, the finding is shadowed. This is optional; implement it only if it can be done without running a container.

If shadowing cannot be determined, `shadowed` stays `False`. A false "not vulnerable" is worse than a false "vulnerable".

### 13.3 Reporting

Shadowed findings are excluded from the counts, the table and `--fail-on-vuln` by default. The report adds one line per image:

```text
    37 findings in files overwritten by a later layer (not reachable at runtime)
    — gosu at /usr/local/bin/gosu. Use --show-shadowed to list them.
```

JSON always includes them, with `"shadowed": true`.

---

## 14. Origin Attribution

A finding is more useful when it says *who* should fix it. Assign `origin` as follows:

| Origin | Rule | Typical remediation |
|---|---|---|
| `os-package` | `package_type` in `deb`, `apk`, `rpm` | Newer base tag, or a package upgrade in the Dockerfile (`apk upgrade`, `apt-get upgrade`) |
| `bundled-tool` | A language package located under a toolchain path that the project did not install: `/usr/local/lib/node_modules/npm`, `/usr/local/lib/node_modules/corepack`, `/opt/yarn-*`, or a Go binary in `/usr/local/bin`, `/usr/sbin`, `/usr/bin` that is not an application artifact (`gosu`, `pebble`, …) | Remove it from the final stage, or rebuild it with a current toolchain |
| `app-dependency` | A language package inside the application's own paths (for example `/app/**`, a fat jar `app.jar`, `node_modules` under the app's working directory) | Bump it in the project manifest; CheckDeps' own manifest scan should show it too |
| `unknown` | None of the above | — |

Also record whether the finding comes from **base-image layers** or from **layers the project's Dockerfile added**. This is known when the scanner gives a layer ID and the base image's layers can be listed (`docker image inspect <base>` → `RootFS.Layers`).

The bundled-tool path list and the known-helper-binary list live in one registry constant. Do not scatter them across the code.

Show attribution in the table as a short column (`OS`, `bundled`, `app`) and in JSON as `origin` plus `from_base_image: true|false|null`.

Cross-check: an `app-dependency` finding whose package and version also appear in CheckDeps' own manifest scan is marked `"also_in_manifest_scan": true`, so the same problem is not reported as two unrelated issues.

---

## 15. Remediation Hints (opt-in)

### 15.1 Freshness (`--check-freshness`)

For each pulled (non-built) image:

1. Read the local digest from `docker image inspect --format '{{json .RepoDigests}}' <ref>`.
2. Read the remote digest from `docker buildx imagetools inspect <ref> --format '{{json .Manifest}}'`, using the platform-specific digest that matches the local architecture.
3. If they differ, report: `A newer image is published for cgr.dev/chainguard/minio:latest (local: 2 weeks old). docker pull … and rescan.`

For each Compose service whose container exists:

- If `docker inspect <container> --format '{{.Image}}'` is not the current local image ID for its reference, report: `Container interloop-minio runs an older image than the local tag; recreate it (docker compose up -d minio).`

Do not pull and do not recreate.

### 15.2 Upgrade candidates (`--suggest-tags`)

For each pulled image and each Dockerfile base image:

1. **Parse the tag into a track.** Separate the version and the variant suffix: `1.27-alpine` → version `1.27`, variant `alpine`; `16-3.4` → `16` and `3.4`; `3.13-management` → `3.13` and `management`; `21-jre-jammy` → `21` and `jre-jammy`.
2. **Generate a small candidate set** without listing the whole registry:
   - the same variant at higher minor versions, probed upward until two consecutive tags do not exist;
   - the same version with a slimmer sibling variant from a maintained list (`-alpine` → `-alpine-slim`, `-slim-bookworm` → `-slim-trixie`);
   - existence is checked with `docker buildx imagetools inspect` (registry metadata only).
3. **Do not cross major versions automatically** when the major version carries data or compatibility (PostgreSQL 16 → 17 needs a dump and restore). Higher-major candidates are listed separately as "major upgrade — check migration notes" and are not scanned unless `--suggest-tags=major`.
4. **Scan each candidate** with the same scanner (remotely where supported; never pulled without `--pull-images`), and show a comparison:

```text
    nginx:1.27-alpine           C 18  H 69
    → nginx:1.30-alpine         C  0  H 13   (same variant)
    → nginx:1.30-alpine-slim    C  1  H  3   (slimmer variant; check modules you use)
```

`latest` and floating tags are reported as such: "floating tag — pin a version to make scans reproducible". They are not probed.

Candidates are suggestions. CheckDeps never claims a candidate is compatible.

### 15.3 End of life (`--check-eol`)

Map an image to a product line with a small registry (`node` → `nodejs`, `postgres`/`postgis` → `postgresql`, `rabbitmq` → `rabbitmq`, `python` → `python`, `nginx` → `nginx`, `eclipse-temurin` → `eclipse-temurin`, `keycloak` → `keycloak`, and Debian/Alpine/Ubuntu codenames such as `bookworm` and `jammy`), then query `https://endoflife.date/api/<product>.json`. Cache the answer with the existing 2-day TTL.

Report, for example, `node:20-alpine — Node.js 20 reached end of life on 2026-04-30`. Images with no mapping are skipped silently. This is a hint and never affects exit codes.

---

## 16. Platform Pitfalls (must-handle)

1. **Encoding.** Read every scanner file and stdout as UTF-8 (`errors="replace"` for display, strict for JSON parsing, with an `OUTPUT_INVALID` error on failure).
2. **No shell.** All commands are argument lists, so Git-Bash/MSYS path rewriting (`/bin/sh` → `C:/Program Files/Git/usr/bin/sh`) cannot happen. Nothing may be passed through `sh -c`.
3. **Compose profiles.** Default to `--profile "*"`, or services such as an e2e-only identity provider are missed.
4. **Variant Compose files** (`docker-compose.sonar.yml`) are separate projects (section 7.2).
5. **Distroless and shell-less images** (Chainguard): no scanner path may depend on running a shell inside the image.
6. **Rate limits.** Probing tags against Docker Hub unauthenticated is rate-limited. Run tag probes sequentially with a small cap (for example 10 probes per image), and report `rate limited` instead of failing.
7. **Large output.** Scanner reports for big images run to several MB. Always write to a temporary file, never parse a captured stdout buffer of unbounded size.

---

## 17. Output

### 17.1 Table (default)

After the existing dependency sections, add a **Container images** section:

```text
Container images — scanner: Docker Scout 1.x  (9 images, 1 build-only base not scanned)

 Image                                   Crit  High  Med  Low   Fixable C/H   Notes
 interloop-nginx                            0     3    1    0       0/3
 interloop-frontend                         0     0    2    0       0/0
 interloop-backend-api                      0     0   41    7       0/0
 interloop-converter                        2    16   38  118       0/0      no fixes published
 interloop-postgres                         2    17   62  184       0/9      +37 shadowed (gosu)
 quay.io/keycloak/keycloak:26.7             1    18   23    7       0/3
 cgr.dev/chainguard/minio:latest            0     4    1    0       0/4      newer image published
```

Then one table per image with findings at or above `--min-severity`, **grouped by package** (in the review, grouping is what made root causes visible):

```text
 interloop-nginx
 Package   Installed   Origin   Findings   Worst   Fixed in     Location
 curl      8.23.0-r0   OS          9 H     HIGH    8.24.0-r0    /usr/bin/curl
 busybox   1.37.0-r35  OS          2 H     HIGH    1.37.0-r36   /bin/busybox
```

The full CVE list per package is shown with `--verbose`, or with `--format list`/`json`.

Hint sections (freshness, candidates, EOL) follow, only when their flags were given.

### 17.2 List

`--format list` adds one line per image finding, in the existing list format:

```text
[image] interloop-nginx  curl 8.23.0-r0  CVE-2026-XXXXX  HIGH  fixed: 8.24.0-r0  /usr/bin/curl
```

and one line per unscannable image (`[image-unscanned] … reason`).

### 17.3 JSON

Additive, so existing keys are unchanged:

```json
{
  "containers": {
    "scanner": { "id": "scout", "version": "1.x", "database_updated": null },
    "images": [
      {
        "reference": "interloop-nginx",
        "role": "built",
        "origin": "compose",
        "service": "nginx",
        "source_file": "docker-compose.yml",
        "built_from": "nginx:1.30-alpine-slim",
        "image_id": "sha256:…",
        "repo_digest": null,
        "created": "2026-12-24T12:58:00Z",
        "status": "scanned",
        "counts": { "CRITICAL": 0, "HIGH": 3, "MEDIUM": 1, "LOW": 0, "UNKNOWN": 0 },
        "fixable_counts": { "CRITICAL": 0, "HIGH": 3, "MEDIUM": 1, "LOW": 0, "UNKNOWN": 0 },
        "shadowed_count": 0,
        "findings": [
          {
            "vuln_id": "CVE-…", "aliases": [], "severity": "HIGH", "cvss_score": 7.5,
            "package": "curl", "package_type": "apk", "purl": "pkg:apk/alpine/curl@8.23.0-r0",
            "installed_version": "8.23.0-r0", "fixed_version": "8.24.0-r0", "fix_state": "fixed",
            "locations": ["/usr/bin/curl"], "layer": null,
            "origin": "os-package", "from_base_image": true, "shadowed": false,
            "also_in_manifest_scan": false
          }
        ],
        "hints": {
          "freshness": null,
          "running_container_outdated": false,
          "tag_candidates": [],
          "eol": null
        }
      }
    ],
    "unscanned": [
      { "reference": "maven:3.9-eclipse-temurin-21", "role": "build-stage", "reason": "build-only base (use --include-build-stages)" }
    ],
    "advisories": { "CVE-…": ["interloop-nginx", "interloop-frontend"] }
  }
}
```

`status` is one of `scanned`, `not_built`, `not_local`, `scanner_failed`, `timeout` or `skipped`.

---

## 18. Exit Codes

Unchanged semantics, extended:

- `--fail-on-vuln`: exit 1 if any non-shadowed image finding is at or above `--min-severity` (with `--fixable-only`, only fixable ones count).
- `--require-container-scan`: exit 1 if scanning was requested and no scanner ran, or any target ended in a status other than `scanned` or `skipped`.
- Hints (freshness, candidates, EOL) never change the exit code.

---

## 19. Cache

Results are cached in the existing cache directory, under a separate key space:

```text
image::<scanner id>::<scanner version>::<image id or repo digest>::<options hash>
```

- The key uses the **image ID or digest, never the tag**, so a re-pulled or rebuilt image is always rescanned.
- The options hash covers anything that changes the scanner's output (offline mode, remote scanning).
- The TTL is the existing 2 days. Advisory databases change daily, so a cached image result older than the TTL is rescanned even if the image has not changed.
- `--clear-cache` clears image results too.
- Tag-existence probes and EOL answers are cached with the same TTL.

---

## 20. Security and Privacy

- **Data leaving the machine.** Docker Scout sends the image's package inventory to Docker's service for matching, while Trivy and Grype match locally against a downloaded database. The scanner section of the report says which applies, and `--verbose` repeats it. `--offline` excludes Scout.
- **Registry credentials** are never read, printed or passed by CheckDeps. Tools use the engine's own credential store. Every logged command line and tool output goes through `redact_secrets()`.
- **Compose `.env` values** are not echoed. Discovery output shows image references, not the resolved environment.
- **No containers are started.** Nothing in this feature executes code from the scanned images.

---

## 21. Process Execution

Use the existing `run_tool()` helper: argument list, no shell, captured output, per-invocation timeout (`--image-timeout`), temporary files removed on success and failure. Images are scanned **sequentially** by default, because scanners are memory- and IO-heavy and the Docker engine serializes much of the work. An optional `--image-workers N` (default 1, maximum 4) may be added later.

Progress is shown per image (`scanning 3/9 interloop-converter…`) on interactive terminals, using the existing `rich` dependency.

---

## 22. Tests

Follow the existing approach in `tests/fake_tools.py`: real child processes standing in for `docker`, `trivy` and `grype`, driven by a config file, so detection, arguments, timeouts, exit codes and temp-file handling are tested for real.

### 22.1 Discovery

- A Compose file with `image:`, `build:`, `build:` plus `image:`, `build.target`, and a service behind a profile. Check that all are discovered with `--profile "*"` and that the default `<project>-<service>` names are right.
- A variant Compose file (`docker-compose.sonar.yml`) is a separate project.
- Dockerfile `FROM` parsing: `--platform`, `@digest`, `AS name`, `FROM <stage>`, `FROM scratch`, a global `ARG` default substituted, an `ARG` without a default left unresolved, line continuations and comments.
- The final stage and build-only stages are classified correctly, and builder bases are not scanned by default.
- Static YAML fallback when `docker` is absent, including `${VAR:-default}`.

### 22.2 Normalization

- Golden files: trimmed real Scout SARIF (including non-ASCII bytes and `_1`/`_2` suffixed rules), Trivy JSON and Grype JSON.
- The SARIF file is read correctly when the process locale is cp1252.
- `fixed_version` `""` and `"not fixed"` both become `None`; `UNSPECIFIED` becomes `UNKNOWN`.
- Purl parsing with URL-encoded versions (`1%3A1.2.13.dfsg-1%2Bdeb12u1`).
- Unknown fields and severities do not crash.

### 22.3 Post-processing

- Suffixed rules are merged into one finding with the union of their locations.
- Shadowed detection from an SBOM that lists two `gosu` versions at one path: the old version's findings are shadowed, excluded from counts and `--fail-on-vuln`, and present in JSON.
- Origin attribution for the npm bundled in a Node image, a Go helper binary, OS packages and an application `node_modules`.
- `--fixable-only` and `--min-severity` combine correctly.

### 22.4 Scanner selection and failure

- Auto order: Trivy, then Grype, then Scout. An explicit scanner that is missing produces missing-tool help and no fallback.
- Docker daemon down: one message for the whole scan, and manifests are still scanned.
- Scout not signed in: `TOOL_EXECUTION_FAILED` with the `docker login` advice.
- A built image that does not exist: `not_built`, and nothing is built.
- Timeout per image: the other images are still scanned.
- `--require-container-scan` exit codes.

### 22.5 Hints

- Freshness: a digest mismatch between local and remote is reported; a container running an outdated image ID is reported.
- Tag tracks: `1.27-alpine`, `16-3.4`, `3.13-management`, `21-jre-jammy`, `latest`; probing stops after two missing tags; no automatic major-version crossing.
- EOL: product mapping, cached answer, unmapped image skipped.

---

## 23. Implementation Plan

1. Models and the Compose/Dockerfile discovery, with `--containers --verbose` printing the discovered targets (no scanning yet).
2. Scanner registry plus Docker Scout (the scanner most likely to be present already); table and JSON output; per-image counts.
3. Trivy and Grype parsers; auto-selection; missing-tool registry entries (verified commands only).
4. Deduplication, origin attribution, `--fixable-only`, grouped-by-package tables, `--format list`.
5. Shadowed-file detection.
6. Cache.
7. Hints: freshness, then EOL, then tag candidates.
8. README: a "Container images" section covering supported scanners, what data leaves the machine, and the flags.
9. Bump the version (minor: new feature).

Each step ships with its tests and leaves the existing manifest scan unchanged.

---

## 24. Acceptance Criteria

1. `checkdeps` with no new flags behaves exactly as before: same output, same exit codes, and no Docker commands run.
2. `checkdeps --containers C:\projects\interloop` discovers all nine Compose services, including the profile-gated identity provider. It reports built images by their Compose names and lists `maven:3.9-eclipse-temurin-21` and `golang:1.27-alpine` as build-only bases that were not scanned.
3. With `--scanner scout --show-shadowed`, the per-image severity counts equal `docker scout quickview <image>` for every image.
4. Without `--show-shadowed`, `interloop-postgres` and `interloop-rabbitmq` report the overwritten `gosu` findings as shadowed and excluded, with the one-line note.
5. On a `node:*-alpine`-based image that still contains npm, the npm findings are attributed `bundled-tool`, not `app-dependency`.
6. Scout SARIF with non-ASCII content parses on Windows without setting `PYTHONUTF8`.
7. With Docker stopped, `checkdeps --containers` still scans the manifests, prints one actionable engine message, and exits 0 unless `--require-container-scan` is given.
8. With no scanner installed, the help names only package managers present on the machine, and only verified commands.
9. `--check-freshness` reports a local `:latest` image older than the registry's, and a container running an older image ID than its tag.
10. `--suggest-tags` on `nginx:1.27-alpine` lists and scans newer `1.x-alpine` tags and the `-alpine-slim` sibling, and never proposes a different major version automatically.
11. No command outside the allow-list in section 3.3 is ever executed. A test asserts this against the fake `docker` invocation log.

---

## 25. Non-Goals

- Distro-aware matching in CheckDeps itself (dpkg/apk/rpm version ordering, backport handling).
- Building, pulling (without `--pull-images`), retagging, pushing or recreating anything.
- Editing Dockerfiles or Compose files, or opening pull requests.
- Kubernetes, Helm, Kustomize, Nomad or Swarm stack files.
- Secret scanning, misconfiguration scanning and licence policy (Trivy and Scout can do these; they are a different feature).
- Image signing and attestation verification.

---

## 26. Future Work

- **SBOM → OSV mode.** Take the image SBOM (`docker scout sbom`, `syft`, `trivy --format cyclonedx`) and match its **language** packages (Go, npm, Maven, PyPI) through CheckDeps' own OSV pipeline, including *Next safe version*. OS packages stay with the scanner until distro version ordering exists.
- **Dockerfile linting hints.** Flag patterns seen in practice: package managers left in the final stage, a missing `apk upgrade`/`apt-get upgrade` step, floating `latest` tags, and root users.
- **Baseline files.** Accept known, unfixable findings (`checkdeps-baseline.json`) so CI fails only on new ones.
- **Compare mode.** `checkdeps --containers --compare <git-ref>` to show which findings a change fixed or introduced.
- **Parallel scanning** (`--image-workers`).

---

## 27. Design Rule

> CheckDeps reports what actually runs.
> For dependencies, the native resolver decides what runs; for containers, the image does.
> A scanner matches packages; CheckDeps explains them: where each one came from, whether it can be reached, whether a fix exists, and what the next step is.
