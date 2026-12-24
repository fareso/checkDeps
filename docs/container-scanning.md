# Container image scanning

This guide covers checkdeps' container image scanning in detail: what it scans, how it decides, what the output means and how to use it in CI. The README's [Container images](../README.md#container-images) section is the short version.

- [Overview](#overview)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [How a scan works](#how-a-scan-works)
- [Image discovery](#image-discovery)
- [Scanners](#scanners)
- [Getting the image to the scanner](#getting-the-image-to-the-scanner)
- [Processing the findings](#processing-the-findings)
- [Reading the table output](#reading-the-table-output)
- [Remediation hints](#remediation-hints)
- [List output](#list-output)
- [JSON output](#json-output)
- [Exit codes and CI](#exit-codes-and-ci)
- [Caching](#caching)
- [Safety: what checkdeps will and won't run](#safety-what-checkdeps-will-and-wont-run)
- [Flag reference](#flag-reference)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)

## Overview

A dependency manifest describes only part of what a containerized application runs. The image also contains an operating system userland (Debian, Alpine, …), a language runtime, and helper binaries such as `gosu` or `tini` that the project never chose. A vulnerability in any of them ships with the application.

With container scanning turned on, checkdeps:

1. **Finds the images** the project builds and runs, by reading its Compose files and Dockerfiles. You can also name images directly with `--image`.
2. **Hands each image to a container scanner**: Trivy, Grype or Docker Scout, whichever is installed. checkdeps doesn't match OS packages against advisories itself. Distro version ordering (dpkg, apk, rpm) and backported security fixes are the scanner's job, and scanners do it well.
3. **Explains the result in checkdeps' own terms**:
   - one finding per advisory and package, after duplicates are merged
   - which findings are in files that a later layer overwrote and that can't run (*shadowed*)
   - who should fix each finding: the OS, the base image's tooling or your application
   - optional hints: newer pulls, better tags and end-of-life bases

Container scanning is **opt-in**. A plain `checkdeps` run never runs a Docker command.

## Requirements

| Requirement | Needed for |
|---|---|
| One scanner: [Trivy](https://trivy.dev/), [Grype](https://github.com/anchore/grype) or [Docker Scout](https://docs.docker.com/scout/) | Any image scan |
| Docker CLI and a running engine | Reading Compose files through `docker compose config`, scanning local images, Docker Scout, and the freshness and tag hints |
| `docker login` | Docker Scout only |
| PyYAML (`pip install PyYAML`, or the `containers` extra) | Reading Compose files when Docker isn't available |

Install a scanner on Windows with winget (see [Optional: a container scanner](../README.md#optional-a-container-scanner)):

```bash
winget install AquaSecurity.Trivy
winget install Anchore.Grype
```

Docker Scout comes with Docker Desktop.

If no scanner is installed, checkdeps detects your platform and package manager and prints an install command. These commands are taken from each tool's official installation page, never guessed. If no verified command exists for your package manager, checkdeps prints the tool's installation page instead.

## Quick start

```bash
# Dependencies and images, in one report
checkdeps --containers C:\projects\myapp

# Images only
checkdeps --containers-only C:\projects\myapp

# One or more specific images
checkdeps --image nginx:1.27-alpine --image postgres:16

# The serious, fixable findings only
checkdeps --containers-only --min-severity HIGH --fixable-only

# Choose the scanner
checkdeps --containers-only --scanner trivy

# Look for ways out: newer pulls, newer tags, end-of-life bases
checkdeps --containers-only --check-freshness --suggest-tags --check-eol

# CI gate
checkdeps --containers --min-severity CRITICAL --fail-on-vuln --require-container-scan --format json
```

## How a scan works

```
discover  ->  plan  ->  select scanner  ->  for each image:                     ->  report
(Compose,     (drop       (auto order or       inspect locally / remote / pull
 Dockerfiles,  build-only  --scanner)          cache lookup
 --image)      bases)                          run scanner, parse output
                                               merge duplicates, detect shadowed files
                                            attribute origins, run hints
```

1. **Discovery** builds a list of image references, each with a *role* (see below) and the file and line that named it.
2. **Planning** removes images that won't be scanned and records why, for example builder-stage bases without `--include-build-stages`, or references with an unset variable.
3. **Scanner selection** picks the first installed scanner (Trivy, then Grype, then Docker Scout), or the one named with `--scanner`.
4. **Each image is scanned in turn.** checkdeps inspects the local image. If it isn't local, the scanner reads it from the registry, or it is pulled with `--pull-images`. Cached results are reused. Otherwise the scanner runs and its output is parsed, duplicates are merged and shadowed files are detected.
5. **Post-processing** decides each finding's origin and whether it came from the base image.
6. **Hints** run if you asked for them.
7. **Output** is printed as a table, list or JSON.

## Image discovery

### Roles

Every discovered image has a role, which decides whether and how it is scanned:

| Role | Meaning | Scanned |
|---|---|---|
| `runtime` | Pulled and run as-is (`image:` in Compose, or `--image`) | Yes |
| `built` | Built by the project (`build:` in Compose) | Yes, the built image itself |
| `base` | The `FROM` image of a Dockerfile's shipped (final or target) stage | Through the built image. On its own only if the built image is missing, or for standalone Dockerfiles |
| `build-stage` | The `FROM` image of a builder stage, which never ships | Only with `--include-build-stages` |

If several sources name the same reference, it is scanned once. The role with the highest priority wins (`runtime` > `built` > `base` > `build-stage`), and the other sources are recorded in `also_named_by` in the JSON output.

### Compose files

In each scanned directory, or in every subdirectory with `-r`, checkdeps looks for:

- **The primary file**: the first that exists of `compose.yaml`, `compose.yml`, `docker-compose.yaml` and `docker-compose.yml`.
- **Its override file**: `compose.override.yaml`, `compose.override.yml`, `docker-compose.override.yaml` or `docker-compose.override.yml`. It is read together with the primary file, as `docker compose` reads it.
- **Variant files** such as `docker-compose.sonar.yml` or `compose.e2e.yaml`. Each is read as a separate project.

`--compose-file FILE` (repeatable) replaces discovery. The files you name are combined in order, like `docker compose -f a.yml -f b.yml`.

**Reading with Docker.** When the Docker CLI is available, checkdeps runs:

```
docker compose -f <files...> --profile * config --format json
```

This applies Compose's own rules: variable interpolation, `extends`, merging and profiles. All profiles are active by default (`--profile *`), so a service behind a profile such as `e2e` or `tools` is still scanned. `--compose-profile NAME` (repeatable) limits the scan to the profiles you name.

**Reading without Docker.** If `docker compose config` isn't available or fails, the files are read statically with PyYAML:

- Variables in `image:` and `build.context` are interpolated from the `.env` file next to the first Compose file, and nowhere else. The process environment isn't used.
- `$VAR`, `${VAR}`, `${VAR:-default}`, `${VAR-default}`, `${VAR:+alt}` and `${VAR+alt}` are supported.
- A `--compose-profile` filter is applied by each service's `profiles:` list.
- A reference that still contains an unset variable is reported as *unresolved* and not scanned. checkdeps never guesses an image name.

**Services.**

- `image:` with no `build:` gives a `runtime` image.
- `build:` gives a `built` image. Its reference is the service's `image:` if set, otherwise Compose's default name `<project>-<service>`. The project name comes from `name:` in the file, otherwise from the directory name.
- The service's Dockerfile (`build.context` plus `build.dockerfile`, by default `Dockerfile`) is parsed with the service's `build.args`, and `build.target` picks the shipped stage. That stage's base becomes a covered `base`, and builder-stage bases become `build-stage` entries.
- The expected container name (`container_name:` or `<project>-<service>-1`) is recorded for the running-container check of `--check-freshness`.

### Dockerfiles

Dockerfiles are files named `Dockerfile`, `Containerfile`, `Dockerfile.*`, `Containerfile.*` or `*.Dockerfile`. A Dockerfile used by a Compose service is parsed in that service's context, and every other Dockerfile is parsed on its own (*standalone*).

The parser understands:

- **Global `ARG` defaults** before the first `FROM`, substituted as `$VAR`, `${VAR}`, `${VAR:-default}`, `${VAR-default}`, `${VAR:+alt}` and `${VAR+alt}`. Compose `build.args` take precedence over defaults.
- **`FROM [--platform=…] image [AS name]`**, including line continuations and comments.
- **Stage references**: `FROM builder` where `builder` is an earlier stage is not an image.
- **`FROM scratch`**, which is not an image.
- **Multi-stage builds**: the last stage, or `build.target`, is the shipped stage. Its base is `base` and the other stages' bases are `build-stage`.

A `FROM` reference with an unresolved variable is reported, not guessed.

### `--image`

`--image REF` scans exactly the references you give (repeatable). On its own it implies `--containers-only` and discovery is skipped. Combine it with `--containers` to also discover the project's images and scan its manifests.

### Seeing what was discovered

`--verbose` prints the discovery summary above the results, for example:

```
compose: docker-compose.yml, docker-compose.override.yml (project "myapp", profiles: *)
  9 services -> 9 images (3 built, 6 pulled)
dockerfiles: 4 (1 not built by Compose)
build-only bases (not scanned): golang:1.24, maven:3.9-eclipse-temurin-21
bases covered by their built image: eclipse-temurin:21-jre, node:24-alpine
```

## Scanners

### Selection

With `--scanner auto` (the default), checkdeps uses the first scanner it finds, in this order:

1. **Trivy**: `trivy` on PATH.
2. **Grype**: `grype` on PATH.
3. **Docker Scout**: `docker scout version` succeeds.

With an explicit `--scanner trivy|grype|scout`, only that scanner is used. If it is missing, checkdeps says so and shows how to install it. It never falls back to another scanner, because a silent fallback would change who sees your SBOM.

### Comparison

| | Trivy | Grype | Docker Scout |
|---|---|---|---|
| Where matching happens | Locally, against a downloaded database | Locally, against a downloaded database | On Docker's service |
| Image content leaves the machine | No | No | The package inventory (SBOM) is sent to Docker |
| Account needed | No | No | Yes, `docker login` |
| Needs a running Docker engine | Only for local images | Only for local images | Yes |
| `--offline` | `--offline-scan --skip-db-update` | Database updates disabled (`GRYPE_DB_AUTO_UPDATE=false`) | Not available, skipped by `auto` |
| Shadowed-file detection | From layer data | From layer data | From `docker scout sbom` |
| Command checkdeps runs | `trivy image --format json --scanners vuln --image-src docker\|remote` | `grype docker:REF\|registry:REF -o json` | `docker scout cves REF --format sarif` |

The report header names the scanner, its version and, when the scanner reports it, its database date. It also says where matching happens. On Trivy's first run, checkdeps tells you it is downloading its vulnerability database, which can take a minute.

### Docker Scout specifics

- Scout's SARIF output has one result for each affected package. checkdeps counts results, as `docker scout quickview` does, so with `--show-shadowed` and no filters its counts equal quickview's.
- Rule IDs with a numeric suffix (`CVE-2026-1965_1`, `CVE-2026-1965_2`) are the same advisory, so the suffix is removed.
- Severity `UNSPECIFIED` is shown as `UNKNOWN` (`?`).
- If Scout reports that you aren't signed in, checkdeps says so once, recommends `docker login`, and doesn't try Scout on the remaining images.

## Getting the image to the scanner

For each image, checkdeps first runs `docker image inspect`:

| Situation | What happens |
|---|---|
| Image is local | The scanner reads it from the engine |
| Not local, scanner can read registries, not `--offline` | Scanned from the registry (shown as *remote*) |
| Not local, `--pull-images` | `docker pull`, then scanned locally |
| Not local, otherwise | `not_local`, with the advice `docker pull <ref> (or --pull-images)` |
| `built` image that doesn't exist | `not_built`, with the advice `docker compose build <service>`. The Dockerfile's shipped base is scanned in its place, so you still see what the image inherits |
| Docker engine not running | Said once. Scout can't scan. Trivy and Grype can still scan remote images. Manifests are scanned regardless |

Each image has a time budget: `--image-timeout`, 600 seconds by default. An image that exceeds it is reported as `timeout` and the scan continues with the next one.

## Processing the findings

### Normalization

Every scanner's output is converted into the same finding fields:

| Field | Description |
|---|---|
| `vuln_id`, `aliases` | Advisory ID (CVE, GHSA, distro ID), suffix-free |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `UNKNOWN` |
| `cvss_score` | When the scanner provides one |
| `package`, `package_type`, `purl` | e.g. `openssl`, `deb`, `pkg:deb/debian/openssl@3.0.15-1` |
| `installed_version`, `fixed_version`, `fix_state` | `fixed_version` is null when no fix is published. `fix_state` is `fixed`, `not_fixed`, `wont_fix` or `unknown` |
| `locations` | Files in the image that the package was found in |
| `layer` | The layer that added it, when known |

Scanner output is read as strict UTF-8 JSON. Output that doesn't parse is reported as a scanner failure (`output_invalid`), never as "no vulnerabilities".

### Merging duplicates

Scanners sometimes report one advisory and package several times, once per file. checkdeps merges these into one finding per (advisory, package, installed version). Locations and aliases are combined, and the highest severity and the first fixed version found are kept.

### Shadowed files

A Dockerfile can overwrite a file that a lower layer provided. A common case is an image that copies a rebuilt `gosu` over the base image's older one. The old file still sits in the lower layer, and some scanners still report it, but it can't run: the container only sees the newest file.

checkdeps detects this in two ways:

- **Docker Scout:** checkdeps runs `docker scout sbom --format json`, which records which layer provides each file and that file's content digest. A path provided again by a later layer, with different content or a different package, is shadowed in the lower layer.
- **Trivy and Grype:** the findings themselves carry layer IDs. They are ordered by the image's layer list from `docker image inspect`. A path that a later layer provides again, with a different package version, is shadowed in the lower layer.

A finding is shadowed only if **every** real file location it has is shadowed. Package-database entries (`/var/lib/dpkg/status`, `/lib/apk/db/installed`, `/usr/share/doc/*/copyright`, rpm databases) record where a scanner learned about a package, not a file that runs, so they never decide this.

Shadowed findings:

- are left out of counts, tables and `--fail-on-vuln`, with a one-line note for each image naming the files
- are listed with `--show-shadowed`
- always appear in JSON with `"shadowed": true`

If Scout's SBOM can't be read, the scan still succeeds, and `--verbose` notes that overwritten files weren't detected.

### Origin: who fixes it

Each finding gets an origin, decided by these rules in order:

| Origin | Shown as | Rule | Typical fix |
|---|---|---|---|
| `os-package` | `OS` | Package type is `deb`, `apk`, `rpm` or `alpm` | A newer base tag, or `apt-get upgrade` / `apk upgrade` in the Dockerfile |
| `bundled-tool` | `bundled` | Under a toolchain the base image ships (`/usr/local/lib/node_modules/npm/`, `corepack`, `yarn`, `/usr/local/go/`, `/opt/java/openjdk/`, …), or a known helper binary (`gosu`, `su-exec`, `tini`, `dumb-init`, `pebble`, `yq`, `confd`, `dockerize`, `gomplate`, `docker-gen`, `supercronic`, `catatonit`) in a system `bin` directory | A newer base image, removing the tool from the final stage, or rebuilding it |
| `app-dependency` | `app` | Under an application directory (`/app/`, `/srv/`, `/usr/src/app/`, `/opt/app/`, `/home/app/`, `/workspace/`, `/code/` or the image's `WORKDIR`), or in a `node_modules` folder outside the system one | Bump the dependency in your manifest |
| `unknown` | `?` | None of the above | Read the location |

If none of the path rules match, checkdeps uses layer data. A finding in a layer of the Dockerfile's base image is `bundled`, and one in a layer the build added is `app`.

These rules live in one table, `CONTAINER_ATTRIBUTION` in `checkdeps.py`.

**`from_base_image`** (JSON) is `true` when the finding's layer belongs to the base image of a built image, `false` when the build added it, and `null` when that can't be determined.

**`also_in_manifest_scan`** (JSON) is `true` for an `app` finding whose package name and version are also in the dependency manifests checkdeps scanned in the same run. It is the same vulnerability seen from two sides, so fix it in the manifest.

## Reading the table output

The default table output has four parts.

**1. Header**

```
Container images -- scanner: Docker Scout 1.28.0  (11 images, 2 build-only bases not scanned)
Docker Scout sends each image's package inventory (SBOM) to Docker's service for matching.
```

**2. Summary table**, one row for each image:

| Column | Meaning |
|---|---|
| Image | The reference as discovered |
| Crit / High / Med / Low | Counts after `--show-shadowed` and `--fixable-only`. `--min-severity` doesn't hide counts, only rows below |
| Fixable C/H | Critical and high findings that have a fixed version |
| Notes | For unscanned images, the reason and advice (`image has not been built; docker compose build backend`). For scanned images: `no fixes published`, `+N shadowed (files)`, `scanned from registry`, and with hints, `newer image published`, `container runs older image` or `<product> <cycle> EOL` |

Images that weren't scanned on purpose are listed below the table as `not scanned: <ref> (<role>) -- <reason>`.

**3. One table for each image**, grouped by package. Each row is one package and version:

| Column | Meaning |
|---|---|
| Package / Installed | Package and version |
| Origin | `OS`, `bundled`, `app` or `?` |
| Findings | How many advisories, by severity |
| Worst | The highest severity |
| Fixed in | The fixed versions the scanner names, sorted naturally |
| Location | One representative file, with `(shadowed)` if it is shadowed |

With `--verbose`, every advisory ID is listed under each table, and the image's source file, its base image and scan notes are printed above it.

If an image has shadowed findings and `--show-shadowed` isn't set, a note follows its table:

```
66 findings in files overwritten by a later layer (not reachable at runtime)
-- gosu at /usr/local/bin/gosu. Use --show-shadowed to list them.
```

**4. Hints**, if you asked for them (see the next section).

## Remediation hints

Hints are opt-in, never change the exit code, and are suggestions only. checkdeps doesn't check compatibility.

### `--check-freshness`

- **Newer published image:** for each pulled (non-built) image, checkdeps compares the local image's digests with the tag's current manifest in the registry (`docker buildx imagetools inspect`), matching your platform. If they differ:
  ```
  A newer image is published for nginx:1.27-alpine (local: 41 days old). docker pull nginx:1.27-alpine and rescan.
  ```
  Images pinned by digest (`@sha256:…`) are reported as pinned and not checked.
- **Running container outdated:** for Compose services, checkdeps runs `docker inspect --type container <name>`. If the running container's image ID differs from the local tag's, it suggests `docker compose up -d <service>`.

### `--suggest-tags` and `--suggest-tags=major`

For each scanned image (for built images, the Dockerfile's base), checkdeps looks for better tags in the same *track*:

- **Same variant, newer minor:** `1.27-alpine` → `1.28-alpine`, `1.29-alpine`, … It keeps probing until two consecutive tags don't exist.
- **Slimmer sibling:** `-alpine` → `-alpine-slim`, `bookworm` → `slim-bookworm`, `jdk` → `jre`, and similar. It is tried for the newest version found.
- **Higher majors:** `17.0` or `17` for an image on `16.x`. They are listed but only scanned with `=major`, because a major upgrade needs migration work.

Each candidate is scanned with the same scanner and shown with its critical and high counts beside the current tag's:

```
Upgrade candidates (suggestions only; compatibility is not checked)
  nginx:1.27-alpine                            C   2  H  11
  -> nginx:1.31-alpine                         C   0  H   1   (same variant)
  -> nginx:1.31-alpine-slim                    C   0  H   0   (slimmer variant; check modules you use)
```

Limits:

- At most 10 registry probes per image. Probing stops at the first rate limit (HTTP 429), with a note.
- Floating tags (`latest`, `stable`, …) aren't probed. checkdeps recommends pinning a version instead.
- Tags that aren't versions are skipped.
- Probe results are cached (see [Caching](#caching)).

### `--check-eol`

checkdeps maps known base images to product lines on [endoflife.date](https://endoflife.date) and reports any that have reached end of life:

```
End of life
  postgres:12 -- postgresql 12 reached end of life on 2024-11-21
```

Mapped images: `node`, `postgres`, `postgis/postgis`, `rabbitmq`, `python`, `nginx`, `eclipse-temurin`, `keycloak`, `golang`, `redis`, `mysql`, `mariadb`, `mongo`, `debian`, `ubuntu`, `alpine`, `php`, `ruby` and `httpd`. Debian and Ubuntu codenames in tags (`bookworm`, `jammy`, …) are also checked. Unmapped images are skipped without a message. API responses are cached.

## List output

`--format list` prints one line per finding, which is easy to `grep`:

```
[image] nginx:1.27-alpine  libxml2 2.13.4-r3  CVE-2025-49794  CRITICAL  fixed: 2.13.9-r0  /lib/apk/db/installed  OS
[image] postgres:16  gosu 1.17  CVE-2024-24790  CRITICAL  fixed: 1.22.4  /usr/local/bin/gosu  bundled  shadowed
[image-unscanned] myapp-backend  not_built  image has not been built (docker compose build backend)
[image-unscanned] golang:1.24  build-stage  build-only base (use --include-build-stages)
[containers] warning: no container scanner found
```

Fields: image, package and version, advisory ID, severity, fixed version (`none` if unfixed), location, origin, and `shadowed` when it applies. Manifest findings keep their existing format in the same output.

## JSON output

`--format json` adds a `containers` object next to the existing manifest results:

```json
{
  "containers": {
    "scanner": {
      "id": "trivy",
      "version": "0.77.0",
      "database_updated": "2026-12-23T06:12:41Z",
      "data_note": "Trivy matches locally against a downloaded database; no image content leaves this machine."
    },
    "engine_error": null,
    "scanner_error": null,
    "missing_tool": null,
    "warnings": [],
    "images": [
      {
        "reference": "nginx:1.27-alpine",
        "role": "runtime",
        "origin": "compose",
        "service": "proxy",
        "source_file": "docker-compose.yml",
        "line": null,
        "profiles": [],
        "built_from": null,
        "also_named_by": [],
        "image_id": "sha256:…",
        "repo_digest": "nginx@sha256:…",
        "created": "2026-11-12T18:22:05Z",
        "status": "scanned",
        "reason": null,
        "advice": null,
        "error_kind": null,
        "remote": false,
        "cached": false,
        "counts": {"CRITICAL": 2, "HIGH": 11, "MEDIUM": 20, "LOW": 3, "UNKNOWN": 0},
        "fixable_counts": {"CRITICAL": 2, "HIGH": 10, "MEDIUM": 15, "LOW": 1, "UNKNOWN": 0},
        "shadowed_count": 0,
        "findings": [
          {
            "vuln_id": "CVE-2025-49794",
            "aliases": [],
            "severity": "CRITICAL",
            "cvss_score": 9.1,
            "package": "libxml2",
            "package_type": "apk",
            "purl": "pkg:apk/alpine/libxml2@2.13.4-r3",
            "installed_version": "2.13.4-r3",
            "fixed_version": "2.13.9-r0",
            "fix_state": "fixed",
            "locations": ["/lib/apk/db/installed"],
            "layer": "sha256:…",
            "origin": "os-package",
            "from_base_image": null,
            "shadowed": false,
            "also_in_manifest_scan": false,
            "summary": "…",
            "published": "…"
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
      {"reference": "golang:1.24", "role": "build-stage", "source_file": "backend/Dockerfile",
       "reason": "build-only base (use --include-build-stages)"}
    ],
    "advisories": {
      "CVE-2025-49794": ["nginx:1.27-alpine"]
    }
  }
}
```

Notes:

- `counts` and `fixable_counts` leave out shadowed findings unless `--show-shadowed` is set. `findings` always includes them, flagged, so tools reading the JSON can decide for themselves.
- `findings` respects `--min-severity` and `--fixable-only`.
- `advisories` maps each advisory ID to the images it affects, which helps when one advisory is in many images.
- `status` is one of `scanned`, `not_built`, `not_local`, `scanner_failed`, `timeout` and `skipped`.
- `missing_tool` uses the same structure as manifest resolvers: tool, platform, package manager and install command.
- The `containers` key is present only when container scanning was requested.

## Exit codes and CI

| Exit | When |
|---|---|
| `0` | Default, including when images have vulnerabilities or Docker isn't running |
| `1` | `--fail-on-vuln` and at least one visible finding (manifest or image) at or above `--min-severity`. Shadowed findings count only with `--show-shadowed` |
| `1` | `--require-container-scan` and either no scanner could run, or an image ended as `not_built`, `not_local`, `scanner_failed` or `timeout` |
| `1` | The existing `--fail-on-unresolved` and `--require-native-resolution` conditions |

Without `--require-container-scan`, a missing scanner or a stopped Docker engine is a warning. checkdeps still scans the manifests and exits 0. This way a developer without Docker can run `checkdeps --containers` without errors, and a CI pipeline can still require that the images were really scanned.

Recommended CI command:

```bash
checkdeps --containers \
  --min-severity HIGH --fixable-only \
  --fail-on-vuln --require-container-scan \
  --format json > checkdeps-report.json
```

Use Trivy or Grype in CI unless sending SBOMs to Docker is acceptable for your project. Build images before the scan, or they are reported as `not_built` and their base images are scanned instead.

## Caching

Results are stored in `~/.checkDeps/cache.json` together with the OSV cache, and expire after 2 days.

| Entry | Key | Notes |
|---|---|---|
| Image scan | `image::<scanner>::<scanner version>::<image ID>::<settings hash>` | Keyed by **image ID, never by tag**, so a rebuilt or re-pulled image is scanned again. A scanner upgrade also invalidates it. The settings hash covers `--offline` and remote mode |
| Tag probe | `tag::<repository>:<tag>` | Whether a candidate tag exists |
| EOL data | `eol::<product>` | endoflife.date responses. Not fetched with `--offline` |

Remote scans (no local image ID) aren't cached. `checkdeps --clear-cache` removes everything. A cached result shows `(cached result)` with `--verbose` and `"cached": true` in JSON. Origins and manifest matches are always recomputed, never cached.

## Safety: what checkdeps will and won't run

Every Docker command goes through one function that refuses anything not on a read-only allow-list:

| Allowed | Used for |
|---|---|
| `docker version` | Engine status |
| `docker compose … config` | Reading Compose files |
| `docker image inspect`, `docker inspect`, `docker history` | Local image and container metadata |
| `docker buildx imagetools inspect` | Registry manifests (freshness, tag probes) |
| `docker scout cves`, `docker scout sbom`, `docker scout version` | Docker Scout |
| `docker pull` | **Only** with `--pull-images` |

checkdeps never runs `build`, `compose up`, `run`, `push`, `login` or anything that creates, changes or deletes containers or images. A command outside the list fails inside checkdeps and the image is reported as skipped. Nothing is run.

Other guarantees:

- Tools are run with argument lists, never through a shell.
- Secrets in tool output (tokens, passwords in URLs) are redacted before display.
- Scanner output goes to a temporary directory that is always deleted, even on failure or timeout.

## Flag reference

| Flag | Default | Description |
|---|---|---|
| `--containers` | off | Scan manifests **and** discover and scan images |
| `--containers-only` | off | Scan images only; skip manifests and OSV |
| `--image REF` | – | Scan this image; repeatable. Alone, implies `--containers-only` without discovery |
| `--compose-file FILE` | discover | Use these Compose files instead of discovering them; repeatable, combined in order |
| `--compose-profile NAME` | `*` | Activate this profile; repeatable |
| `--scanner NAME` | `auto` | `auto`, `trivy`, `grype` or `scout` |
| `--include-build-stages` | off | Also scan builder-stage base images |
| `--fixable-only` | off | Only findings with a fixed version |
| `--show-shadowed` | off | Include findings in overwritten files in counts, tables and `--fail-on-vuln` |
| `--check-freshness` | off | Newer published images and outdated running containers |
| `--suggest-tags[=minor\|major]` | off | Newer and slimmer tags; `=major` also scans higher majors |
| `--check-eol` | off | End-of-life base images |
| `--pull-images` | off | Allow `docker pull` for images that aren't local |
| `--image-timeout SECONDS` | `600` | Time budget for each image |
| `--require-container-scan` | off | Exit 1 if images couldn't be scanned |

These general flags apply to images as well:

- `--min-severity`
- `--fail-on-vuln`
- `--format table|list|json`
- `--verbose`: discovery details, notes, advisory IDs, and the scanner's output on failure
- `--offline`: no network scanners, scanner databases not updated
- `-r`: also look for Compose files and Dockerfiles in subdirectories
- `--clear-cache`

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `no container scanner found` | Install Trivy, Grype or Docker Scout. checkdeps prints a command for your platform |
| `Docker Scout needs you to be signed in` | Run `docker login`, or use `--scanner trivy` / `--scanner grype` |
| `Docker is not installed` / engine not running | Start Docker Desktop. Manifests are still scanned. Trivy and Grype can still scan registry images |
| Image shows `not built` | Run the `docker compose build <service>` it suggests. Until then its base image is scanned instead |
| Image shows `not local` | `docker pull <ref>`, or rerun with `--pull-images`, or don't use `--offline` so the scanner can read the registry |
| Image shows `timeout` | Increase `--image-timeout`. Large images and Trivy's first database download can be slow |
| Image shows `scanner failed` | Rerun with `--verbose` to see the scanner's command and the end of its output |
| A service behind a profile is missing | Check `--compose-profile`. The default `*` includes all profiles |
| `unresolved image reference: unset variable …` | Set the variable in the environment or the `.env` file next to the Compose file |
| Counts differ from `docker scout quickview` | Add `--show-shadowed` and remove filters. Also check that the result isn't `cached` from before Scout's database changed (`--clear-cache`) |
| `--suggest-tags` stops early | Registry rate limit or the 10-probe cap. Rerun later; results already probed are cached |

## Limitations

- Shadowed files are detected from scanner metadata (Scout's SBOM, or layer IDs from Trivy and Grype). checkdeps doesn't read image filesystems itself, so a scanner that reports no layer data gives no shadowed-file detection.
- Images are scanned one at a time.
- Origin attribution is based on rules. Unusual layouts may get `?` or the wrong origin. The rules are in `CONTAINER_ATTRIBUTION`.
- Tag suggestions only follow `MAJOR.MINOR[-variant]` tracks and a fixed list of slimmer siblings. They don't check compatibility.
- EOL checks cover only the mapped images listed above.
- Windows container images haven't been tested.
