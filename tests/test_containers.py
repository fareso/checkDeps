"""
Tests for specs/checkdeps-container-image-scanning-spec.md.

Scanners and the docker CLI are stood in for by real child processes (see
fake_tools), so detection, argument lists, exit codes, timeouts and temporary
output files are exercised for real.  The Docker Scout fixtures are trimmed
from real ``docker scout cves --format sarif`` / ``docker scout sbom`` output;
the Trivy and Grype fixtures follow those tools' documented JSON schemas.
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

import checkdeps
from checkdeps import (
    ContainerOptions,
    ImageFinding,
    ImageResult,
    ImageRole,
    ImageStatus,
    ImageTarget,
    ParseReport,
    ToolErrorKind,
    apply_layer_shadowing,
    apply_sbom_index,
    attribute_origin,
    canonical_vuln_id,
    compose_projects,
    container_json,
    container_scan_incomplete,
    container_vulnerable_count,
    dedupe_image_findings,
    discover_images,
    docker_command_allowed,
    eol_candidates,
    index_scout_sbom,
    parse_dockerfile,
    parse_grype_json,
    parse_purl,
    parse_scout_sarif,
    parse_tag_track,
    parse_trivy_json,
    read_compose_static,
    scan_containers,
    severity_counts,
    substitute_variables,
    visible_findings,
)
from fake_tools import executable_name, install_scripted_tool, invocations

FIXTURES = Path(__file__).parent / "fixtures" / "containers"
REPO = Path(__file__).resolve().parent.parent


def fixture_bytes(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def fixture_text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture(autouse=True)
def isolated_cache(tmp_path, monkeypatch):
    """Never read or write the user's real ~/.checkDeps cache."""
    cache_dir = tmp_path / "cache"
    monkeypatch.setattr(checkdeps, "CACHE_DIR", cache_dir)
    monkeypatch.setattr(checkdeps, "CACHE_FILE", cache_dir / "cache.json")
    return cache_dir


def inspect_json(image_id: str, digests=(), layers=("sha256:l1",),
                 created="2026-12-01T00:00:00Z", workdir="") -> list:
    return [{"Id": image_id, "RepoDigests": list(digests), "Created": created,
             "RootFS": {"Layers": list(layers)}, "Architecture": "amd64",
             "Os": "linux", "Config": {"WorkingDir": workdir}}]


class Tools:
    """Fake executables on a private PATH, answered by shutil.which."""

    def __init__(self, directory: Path, monkeypatch):
        self.directory = directory
        self.paths: dict = {}
        monkeypatch.setattr(checkdeps.shutil, "which",
                            lambda command: self.paths.get(command))

    def add(self, command: str, rules: list, default: dict | None = None) -> Path:
        name = executable_name(command)
        path = install_scripted_tool(self.directory, name, rules, default)
        self.paths[command] = str(path)
        return path

    def calls(self, command: str) -> list:
        return [c["argv"] for c in invocations(self.directory, executable_name(command))]


@pytest.fixture
def tools(tmp_path, monkeypatch):
    return Tools(tmp_path / "bin", monkeypatch)


ENGINE_UP = {"match": ["version", "--format"], "stdout": "29.1.0\n"}
ENGINE_DOWN = {"match": ["version", "--format"], "stdout": "\n",
               "stderr": "Cannot connect to the Docker daemon", "exit_code": 1}
NO_SCOUT = {"match": ["scout", "version"], "stderr": "'scout' is not a docker command",
            "exit_code": 1}
SCOUT_VERSION = {"match": ["scout", "version"], "stdout": "version: v1.28.0 (go1.26)\n"}


def docker_rules(*extra, engine=ENGINE_UP, scout=NO_SCOUT, compose=None,
                 images=None) -> list:
    rules = [engine, scout]
    if compose is not None:
        rules.append({"match": ["compose", "config"], "stdout": compose})
    for reference, data in (images or {}).items():
        rules.append({"match": ["image", "inspect", reference], "stdout": data})
    rules.extend(extra)
    rules.append({"match": ["image", "inspect"], "stderr": "Error: No such image",
                  "exit_code": 1})
    return rules


def trivy_rules(*extra, payload=None) -> list:
    return [
        {"match": ["version", "--format"],
         "stdout": {"Version": "0.60.0",
                    "VulnerabilityDB": {"UpdatedAt": "2026-12-23T00:00:00Z"}}},
        *extra,
        {"match": ["image"], "output_flag": "--output",
         "payload": payload if payload is not None else fixture_text("trivy_node.json")},
    ]


def options(**overrides) -> ContainerOptions:
    defaults = dict(discover=True, compose_profiles=["*"])
    defaults.update(overrides)
    return ContainerOptions(**defaults)


# ---------------------------------------------------------------------------
# 22.1 Discovery: Dockerfiles
# ---------------------------------------------------------------------------


def test_dockerfile_from_parsing(tmp_path):
    dockerfile = write(tmp_path / "Dockerfile", """\
# syntax=docker/dockerfile:1
ARG NODE_VERSION=24
ARG REGISTRY
ARG DIGEST_IMAGE="alpine@sha256:abc"
FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-alpine AS deps
RUN echo hi
FROM ${REGISTRY}/tool:1 AS tool
FROM ${DIGEST_IMAGE} as pinned
FROM scratch AS empty
FROM \\
  # a comment inside a continuation
  golang:1.27-alpine \\
  AS builder
FROM deps AS runner
COPY --from=builder /x /x
""")
    info = parse_dockerfile(dockerfile)
    stages = {s.name: s for s in info.stages}
    assert stages["deps"].image == "node:24-alpine"
    assert stages["deps"].platform == "$BUILDPLATFORM"
    assert stages["deps"].line == 5
    assert stages["tool"].image is None and "REGISTRY" in stages["tool"].unresolved
    assert stages["pinned"].image == "alpine@sha256:abc"
    assert stages["empty"].scratch
    assert stages["builder"].image == "golang:1.27-alpine"
    assert stages["builder"].line == 10
    assert stages["runner"].stage_ref == stages["deps"].index
    # The shipped stage is the last one; it builds on "deps", so node is the base.
    assert info.shipped_base().image == "node:24-alpine"
    assert info.shipped_base("builder").image == "golang:1.27-alpine"


def test_dockerfile_roles_and_build_args(tmp_path):
    dockerfile = write(tmp_path / "Dockerfile", """\
ARG JAVA=21
FROM maven:3.9-eclipse-temurin-${JAVA} AS builder
FROM eclipse-temurin:${JAVA}-jre-jammy
""")
    targets = checkdeps._dockerfile_targets(parse_dockerfile(dockerfile), None, "Dockerfile")
    roles = {t.reference: t.role for t in targets}
    assert roles == {"maven:3.9-eclipse-temurin-21": ImageRole.BUILD_STAGE,
                     "eclipse-temurin:21-jre-jammy": ImageRole.BASE}
    # Compose build.args override declared ARG defaults.
    info = parse_dockerfile(dockerfile, {"JAVA": "25"})
    assert info.shipped_base().image == "eclipse-temurin:25-jre-jammy"


def test_variable_substitution_forms():
    values = {"A": "1", "EMPTY": ""}
    assert substitute_variables("x-${A}-$A", values) == ("x-1-1", [])
    assert substitute_variables("${EMPTY:-d}|${EMPTY-d}|${NOPE:-d}", values)[0] == "d||d"
    assert substitute_variables("${A:+set}${NOPE:+set}", values)[0] == "set"
    assert substitute_variables("${NOPE}", values) == ("${NOPE}", ["NOPE"])


# ---------------------------------------------------------------------------
# 22.1 Discovery: Compose
# ---------------------------------------------------------------------------

COMPOSE = """\
services:
  web:
    image: nginx:${NGINX_TAG:-1.30-alpine}
  api:
    build: ./api
  db:
    build:
      context: ./db
      target: runtime
    image: shop-db:local
  idp:
    image: quay.io/keycloak/keycloak:26.7
    profiles: ["e2e"]
  broken:
    image: registry.example/${UNSET_VAR}/x:1
"""


def make_compose_project(root: Path) -> Path:
    write(root / "docker-compose.yml", COMPOSE)
    write(root / ".env", "NGINX_TAG=1.31-alpine\n")
    write(root / "api" / "Dockerfile", "FROM python:3.12-slim\n")
    write(root / "db" / "Dockerfile",
          "FROM golang:1.27-alpine AS gosu\nFROM postgres:16 AS runtime\n"
          "FROM runtime AS debug\n")
    write(root / "docker-compose.sonar.yml", "services:\n  sonar:\n    image: sonarqube:lts\n")
    return root


def test_compose_projects_keep_variants_separate(tmp_path):
    root = make_compose_project(tmp_path / "shop")
    write(root / "docker-compose.override.yml", "services: {}\n")
    projects = [[p.name for p in files] for files in compose_projects(root)]
    assert projects == [["docker-compose.yml", "docker-compose.override.yml"],
                        ["docker-compose.sonar.yml"]]


def test_static_compose_fallback(tmp_path, tools):
    pytest.importorskip("yaml")
    root = make_compose_project(tmp_path / "shop")
    data, notes, error = read_compose_static([root / "docker-compose.yml"], ["*"])
    assert error is None
    assert data["name"] == "shop"
    assert data["services"]["web"]["image"] == "nginx:1.31-alpine"   # from .env
    assert data["services"]["broken"]["_unresolved"] == ["UNSET_VAR"]
    assert "idp" in data["services"]
    without = read_compose_static([root / "docker-compose.yml"], ["default"])[0]
    assert "idp" not in without["services"]

    # docker absent: discovery falls back to the static reader.
    result = discover_images([root], options(), docker=None)
    by_ref = {t.reference: t for t in result.targets}
    assert by_ref["shop-api"].role == ImageRole.BUILT        # <project>-<service>
    assert by_ref["shop-api"].built_from == "python:3.12-slim"
    assert by_ref["shop-db:local"].built_from == "postgres:16"  # honours build.target
    assert by_ref["golang:1.27-alpine"].role == ImageRole.BUILD_STAGE
    assert by_ref["quay.io/keycloak/keycloak:26.7"].profiles == ("e2e",)
    assert "sonarqube:lts" in by_ref                       # variant file, own project
    assert "python:3.12-slim" in result.covered_bases
    assert [t.unresolved for t in result.targets.unresolved] == [
        "unset variable UNSET_VAR in image"]


def test_compose_through_engine_uses_all_profiles(tmp_path, tools):
    root = make_compose_project(tmp_path / "shop")
    config = {"name": "shop", "services": {
        "web": {"image": "nginx:1.31-alpine"},
        "api": {"build": {"context": str(root / "api"), "dockerfile": "Dockerfile"}},
        "idp": {"image": "quay.io/keycloak/keycloak:26.7", "profiles": ["e2e"]},
    }}
    docker = tools.add("docker", docker_rules(compose=config))
    result = discover_images([root], options(), checkdeps.find_docker())
    assert {t.reference for t in result.targets} >= {
        "nginx:1.31-alpine", "shop-api", "quay.io/keycloak/keycloak:26.7"}
    compose_calls = [c for c in tools.calls("docker") if "compose" in c]
    assert compose_calls[0][-3:] == ["config", "--format", "json"]
    assert ["--profile", "*"] == compose_calls[0][compose_calls[0].index("--profile"):][:2]
    assert docker.exists()


def test_build_only_bases_are_listed_not_scanned(tmp_path, tools):
    root = make_compose_project(tmp_path / "shop")
    tools.add("docker", docker_rules(engine=ENGINE_DOWN, compose={"name": "shop", "services": {
        "db": {"build": {"context": str(root / "db"), "dockerfile": "Dockerfile",
                         "target": "runtime"}, "image": "shop-db:local"}}}))
    creport = scan_containers([root], options())
    unscanned = {u["reference"]: u for u in creport.unscanned}
    assert unscanned["golang:1.27-alpine"]["reason"].startswith("build-only base")
    assert "golang:1.27-alpine" not in [r.target.reference for r in creport.images]


# ---------------------------------------------------------------------------
# 22.2 Normalization
# ---------------------------------------------------------------------------


def test_scout_sarif_golden_postgres():
    raw = fixture_bytes("scout_postgres.sarif")
    assert any(b > 127 for b in raw)                    # real non-ASCII content
    notes: list = []
    findings = parse_scout_sarif(raw, "interloop-postgres", notes)
    by_key = {(f.vuln_id, f.package, f.installed_version): f for f in findings}
    gosu = by_key[("CVE-2026-78663", "stdlib", "1.24.6")]
    assert gosu.severity == "CRITICAL"
    assert gosu.package_type == "golang"
    assert gosu.locations == ["/usr/local/bin/gosu"]
    assert gosu.fixed_version and gosu.fix_state == "fixed"
    # One rule, two packages: one finding per result, versions URL-decoded.
    gdal = sorted(f.installed_version for f in findings if f.vuln_id == "CVE-2025-29480")
    assert gdal == ["3.10.3+dfsg-1", "3.13.3+dfsg-2.pgdg13+1"]
    assert all(f.fixed_version is None and f.fix_state == "not_fixed"
               for f in findings if f.vuln_id == "CVE-2025-29480")
    assert any(f.severity == "UNKNOWN" for f in findings)  # UNSPECIFIED
    assert any("\u2019" in f.summary for f in findings)    # decoded as UTF-8


def test_scout_suffixed_rules_merge():
    findings = dedupe_image_findings(parse_scout_sarif(fixture_bytes("scout_nginx.sarif")))
    curl = [f for f in findings if f.package == "curl"]
    assert len(curl) == 1
    assert curl[0].vuln_id == "CVE-2026-1965"
    assert curl[0].locations == ["/usr/bin/curl", "/usr/lib/libcurl.so.4"]
    assert curl[0].severity == "HIGH" and curl[0].cvss_score == 7.5
    assert canonical_vuln_id("CVE-2026-1965_2") == "CVE-2026-1965"


def test_scout_sarif_parses_under_cp1252_without_pythonutf8(tmp_path):
    """Acceptance 6: a cp1252 child process parses UTF-8 SARIF."""
    script = (
        "import sys, locale; sys.path.insert(0, sys.argv[2]); import checkdeps;"
        "f = checkdeps.parse_scout_sarif(open(sys.argv[1], 'rb').read());"
        "print(len(f), locale.getpreferredencoding(False))"
    )
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    env["PYTHONUTF8"] = "0"
    process = subprocess.run(
        [sys.executable, "-X", "utf8=0", "-c", script,
         str(FIXTURES / "scout_postgres.sarif"), str(REPO)],
        capture_output=True, text=True, env=env, timeout=60)
    assert process.returncode == 0, process.stderr
    assert int(process.stdout.split()[0]) > 0


def test_fixed_version_empty_and_not_fixed_mean_none():
    sarif = {"runs": [{"tool": {"driver": {"rules": [
        {"id": "CVE-1", "properties": {"purls": ["pkg:deb/debian/a@1"],
                                       "fixed_version": "", "cvssV3_severity": "LOW"}},
        {"id": "CVE-2", "properties": {"purls": ["pkg:deb/debian/b@1"],
                                       "fixed_version": "not fixed",
                                       "cvssV3_severity": "UNSPECIFIED"}},
    ]}}, "results": []}]}
    findings = parse_scout_sarif(json.dumps(sarif).encode())
    assert [f.fixed_version for f in findings] == [None, None]
    assert [f.severity for f in findings] == ["LOW", "UNKNOWN"]


def test_purl_parsing_decodes_versions():
    purl = parse_purl("pkg:deb/debian/zlib@1%3A1.2.13.dfsg-1%2Bdeb12u1?os_name=debian")
    assert purl["type"] == "deb" and purl["namespace"] == "debian"
    assert purl["name"] == "zlib" and purl["version"] == "1:1.2.13.dfsg-1+deb12u1"
    assert purl["qualifiers"] == {"os_name": "debian"}
    go = parse_purl("pkg:golang/golang.org/x/net@v0.30.0")
    assert checkdeps.package_display_name(go["type"], go["namespace"], go["name"]) \
        == "golang.org/x/net"
    npm = parse_purl("pkg:npm/%40next/env@15.0.0")
    assert checkdeps.package_display_name("npm", npm["namespace"], npm["name"]) == "@next/env"


def test_trivy_golden():
    notes: list = []
    findings = parse_trivy_json(fixture_bytes("trivy_node.json"), "example-frontend", notes)
    by_id = {f.vuln_id: f for f in findings}
    busybox = by_id["CVE-2026-0001"]
    assert (busybox.package, busybox.package_type, busybox.installed_version) == \
        ("busybox", "apk", "1.37.0-r18")
    assert busybox.layer == "sha256:base1" and busybox.cvss_score == 7.5
    assert busybox.published == "2026-02-03"
    zlib = by_id["CVE-2026-0002"]
    assert zlib.fixed_version is None and zlib.fix_state == "not_fixed"
    assert zlib.severity == "UNKNOWN" and notes                 # unknown severity noted
    npm = by_id["CVE-2024-21538"]
    assert npm.locations == ["/usr/local/lib/node_modules/npm/node_modules/cross-spawn/package.json"]
    assert npm.cvss_score == 7.7
    assert by_id["CVE-2025-58187"].locations == ["/usr/local/bin/gosu"]  # from Target
    assert by_id["GHSA-xxxx-yyyy-zzzz"].aliases == ["CVE-2026-0003"]


def test_grype_golden():
    findings = parse_grype_json(fixture_bytes("grype_alpine.json"), "x")
    by_id = {f.vuln_id: f for f in findings}
    curl = by_id["CVE-2026-0101"]
    assert curl.severity == "CRITICAL" and curl.cvss_score == 9.8
    assert curl.fixed_version == "8.24.0-r0" and curl.fix_state == "fixed"
    assert curl.aliases == ["GHSA-aaaa-bbbb-cccc"]
    assert curl.layer == "sha256:base1"
    assert curl.summary == "curl: heap overflow in the SOCKS5 handshake."
    net = by_id["GHSA-dddd-eeee-ffff"]
    assert net.package == "golang.org/x/net" and net.fix_state == "wont_fix"
    assert net.severity == "LOW"
    assert by_id["CVE-2026-0102"].severity == "UNKNOWN"
    assert checkdeps.grype_database_built(fixture_bytes("grype_alpine.json")) \
        == "2026-12-23T01:02:03Z"


@pytest.mark.parametrize("parser", [parse_scout_sarif, parse_trivy_json, parse_grype_json])
@pytest.mark.parametrize("document", [
    {}, [], {"runs": [{}]}, {"Results": [{"Vulnerabilities": [{}]}]},
    {"matches": [{}]}, {"runs": [{"tool": {"driver": {"rules": [{}]}},
                                  "results": [{"ruleId": "X_1", "ruleIndex": 9}]}]},
])
def test_parsers_never_crash_on_unknown_shapes(parser, document):
    for finding in parser(json.dumps(document).encode()):
        assert finding.severity in checkdeps.SEVERITY_ORDER


def test_invalid_scanner_output_is_output_invalid():
    with pytest.raises(checkdeps.ScannerOutputError):
        parse_trivy_json(b"\xff\xfe not json")


# ---------------------------------------------------------------------------
# 22.3 Post-processing
# ---------------------------------------------------------------------------


def test_sbom_marks_overwritten_gosu_findings_shadowed():
    findings = dedupe_image_findings(parse_scout_sarif(fixture_bytes("scout_postgres.sarif")))
    index = index_scout_sbom(fixture_bytes("scout_postgres_sbom.json"))
    apply_sbom_index(findings, index)
    shadowed = [f for f in findings if f.shadowed]
    assert shadowed and all(f.package == "stdlib" and f.installed_version == "1.24.6"
                            for f in shadowed)
    assert all(f.layer for f in shadowed)
    assert not any(f.shadowed for f in findings if f.package_type == "deb")

    result = ImageResult(ImageTarget("interloop-postgres", "compose", "c.yml"),
                         status=ImageStatus.SCANNED, findings=findings)
    opts = options()
    counts = severity_counts(visible_findings(result, opts))
    assert sum(counts.values()) == len(findings) - len(shadowed)
    shown = options(show_shadowed=True)
    assert sum(severity_counts(visible_findings(result, shown)).values()) == len(findings)
    report = checkdeps.ContainerReport(images=[result])
    data = container_json(report, opts)
    assert data["images"][0]["shadowed_count"] == len(shadowed)
    assert sum(1 for f in data["images"][0]["findings"] if f["shadowed"]) == len(shadowed)
    # Shadowed findings never count towards --fail-on-vuln.
    critical = options(min_severity="CRITICAL")
    assert container_vulnerable_count(report, critical) == sum(
        1 for f in findings if f.severity == "CRITICAL" and not f.shadowed)


def test_layer_shadowing_for_layer_aware_scanners():
    old = ImageFinding("i", "CVE-1", [], "HIGH", None, "stdlib", "golang", None, "1.18",
                       "1.19", "fixed", ["/usr/local/bin/gosu"], "sha256:l1")
    new = ImageFinding("i", "CVE-2", [], "LOW", None, "stdlib", "golang", None, "1.27",
                       None, "unknown", ["/usr/local/bin/gosu"], "sha256:l3")
    apply_layer_shadowing([old, new], ["sha256:l1", "sha256:l2", "sha256:l3"])
    assert old.shadowed and not new.shadowed


def finding(package, ptype, location, **kw):
    return ImageFinding("img", "CVE-X", [], kw.pop("severity", "HIGH"), None, package,
                        ptype, None, "1.0", kw.pop("fixed", None), "unknown", [location],
                        None, **kw)


@pytest.mark.parametrize("package, ptype, location, workdir, expected", [
    ("openssl", "apk", "/lib/apk/db/installed", "", "os-package"),
    ("cross-spawn", "npm",
     "/usr/local/lib/node_modules/npm/node_modules/cross-spawn/package.json", "/app",
     "bundled-tool"),
    ("stdlib", "golang", "/usr/local/bin/gosu", "", "bundled-tool"),
    ("stdlib", "golang", "/usr/bin/pebble", "", "bundled-tool"),
    ("next", "npm", "/app/node_modules/next/package.json", "/app", "app-dependency"),
    ("lodash", "npm", "/srv/web/node_modules/lodash/package.json", "/srv/web",
     "app-dependency"),
    ("lodash", "npm", "/home/node/site/node_modules/lodash/package.json", "",
     "app-dependency"),
    ("mystery", "golang", "/usr/bin/minio", "", "unknown"),
])
def test_origin_attribution(package, ptype, location, workdir, expected):
    assert attribute_origin(finding(package, ptype, location), workdir) == expected


def test_also_in_manifest_scan_cross_check():
    report = ParseReport(dependencies=[
        checkdeps.Dependency("next", "15.0.0", "npm", "package-lock.json")])
    item = finding("next", "npm", "/app/node_modules/next/package.json")
    item.installed_version = "15.0.0"
    result = ImageResult(ImageTarget("web", "compose", "c.yml"),
                         status=ImageStatus.SCANNED, findings=[item],
                         local=checkdeps.LocalImage("sha256:1", [], "", [], working_dir="/app"))
    checkdeps.postprocess_findings(result, report)
    assert item.origin == "app-dependency" and item.also_in_manifest_scan


def test_fixable_only_and_min_severity_combine():
    findings = [finding("a", "deb", "/x", severity="CRITICAL", fixed="2"),
                finding("b", "deb", "/x", severity="CRITICAL"),
                finding("c", "deb", "/x", severity="HIGH", fixed="2"),
                finding("d", "deb", "/x", severity="LOW", fixed="2")]
    result = ImageResult(ImageTarget("i", "explicit", "--image"),
                         status=ImageStatus.SCANNED, findings=findings)
    picked = visible_findings(result, options(fixable_only=True), "HIGH")
    assert [f.package for f in picked] == ["a", "c"]
    assert [f.package for f in visible_findings(result, options(), "CRITICAL")] == ["a", "b"]


# ---------------------------------------------------------------------------
# 22.4 Scanner selection and failure
# ---------------------------------------------------------------------------


def test_auto_selection_order(tools):
    docker = tools.add("docker", docker_rules(scout=SCOUT_VERSION))
    tools.add("grype", [{"match": ["version"], "stdout": {"version": "0.99.0"}}])
    trivy = tools.add("trivy", trivy_rules())
    cmd = checkdeps.find_docker()

    def chosen():
        creport = checkdeps.ContainerReport()
        profile, _ = checkdeps.select_scanner(cmd, options(), creport)
        return profile.id if profile else None

    assert chosen() == "trivy"
    del tools.paths["trivy"]
    assert chosen() == "grype"
    del tools.paths["grype"]
    assert chosen() == "scout"
    assert docker.exists() and trivy.exists()


def test_explicit_scanner_missing_has_no_fallback(tmp_path, tools):
    tools.add("docker", docker_rules(scout=SCOUT_VERSION))
    creport = scan_containers([tmp_path], options(scanner="trivy", images=["nginx:1"],
                                                  discover=False))
    assert creport.missing_tool.tool_id == "trivy"
    assert creport.scanner is None
    assert not any("scout" in c for c in tools.calls("docker") if "cves" in c)
    assert container_scan_incomplete(creport)


def test_no_scanner_help_names_only_verified_commands(tools, monkeypatch):
    creport = checkdeps.ContainerReport(targets_found=9)
    creport.missing_tool = checkdeps._scanner_missing(
        "grype", "checkdeps --containers .", 9)
    monkeypatch.setattr(checkdeps, "detect_package_manager",
                        lambda *a, **k: checkdeps.PACKAGE_MANAGERS_BY_ID["winget"])
    lines = checkdeps.missing_scanner_lines(creport, options(), platform="windows")
    text = "\n".join(lines)
    assert "winget install Anchore.Grype" in text
    assert "9 images" in text and "checkdeps --containers ." in text
    # With winget, Trivy (no verified winget command) is skipped for Grype.
    assert checkdeps.recommended_scanner_tool() == "grype"
    monkeypatch.setattr(checkdeps, "detect_package_manager", lambda *a, **k: None)
    assert checkdeps.recommended_scanner_tool() == "trivy"
    homepage = "\n".join(checkdeps.missing_scanner_lines(
        checkdeps.ContainerReport(targets_found=1,
                                  missing_tool=checkdeps._scanner_missing("trivy", "x", 1)),
        options(), platform="windows"))
    assert "https://trivy.dev/" in homepage


def test_engine_down_one_message_and_manifests_still_scanned(tmp_path, tools,
                                                             monkeypatch, capsys):
    """Acceptance 7."""
    root = make_compose_project(tmp_path / "shop")
    tools.add("docker", docker_rules(engine=ENGINE_DOWN, scout=SCOUT_VERSION,
                                     compose={"name": "shop", "services": {
                                         "web": {"image": "nginx:1.31-alpine"},
                                         "idp": {"image": "keycloak:1"}}}))
    report = ParseReport(dependencies=[checkdeps.Dependency("x", "1.0", "PyPI", "r.txt")])
    monkeypatch.setattr(checkdeps, "discover_and_parse", lambda *a, **k: report)
    monkeypatch.setattr(checkdeps, "query_osv", lambda *a, **k: {})
    for argv, code in ((["--containers"], 0),
                       (["--containers", "--require-container-scan"], 1)):
        monkeypatch.setattr("sys.argv", ["checkdeps", *argv, str(root)])
        assert run_main() == code
        out = capsys.readouterr().out
        assert out.count("engine is not running") == 1
        assert "No vulnerabilities found" in out          # manifest section ran


def run_main() -> int:
    """checkdeps.main() as an exit code."""
    try:
        checkdeps.main()
    except SystemExit as exc:
        return exc.code or 0
    return 0


class _no_exit:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is SystemExit and exc.code in (0, None):
            return True
        return False


def test_scout_not_signed_in(tmp_path, tools):
    tools.add("docker", docker_rules(
        {"match": ["scout", "cves"], "exit_code": 1,
         "stderr": "ERROR: log in with your Docker ID or email address to use docker scout"},
        scout=SCOUT_VERSION,
        images={"a:1": inspect_json("sha256:a"), "b:1": inspect_json("sha256:b")}))
    creport = scan_containers([tmp_path], options(images=["a:1", "b:1"], discover=False))
    assert [r.error_kind for r in creport.images][0] == ToolErrorKind.TOOL_EXECUTION_FAILED
    assert all(r.advice == "docker login" for r in creport.images)
    # The second image is not attempted once sign-in is known to be missing.
    assert sum(1 for c in tools.calls("docker") if "cves" in c) == 1


def test_built_image_missing_is_not_built_and_never_built(tmp_path, tools):
    root = make_compose_project(tmp_path / "shop")
    tools.add("docker", docker_rules(
        {"match": ["scout", "cves"], "output_flag": "--output",
         "payload": fixture_text("scout_nginx.sarif")},
        {"match": ["scout", "sbom"], "exit_code": 1},
        scout=SCOUT_VERSION,
        compose={"name": "shop", "services": {
            "api": {"build": {"context": str(root / "api"), "dockerfile": "Dockerfile"}}}},
        images={"python:3.12-slim": inspect_json("sha256:py")}))
    creport = scan_containers([root], options())
    by_ref = {r.target.reference: r for r in creport.images}
    assert by_ref["shop-api"].status == ImageStatus.NOT_BUILT
    assert by_ref["shop-api"].advice == "docker compose build api"
    # Base images are scanned in their own right when no built image exists.
    assert by_ref["python:3.12-slim"].status == ImageStatus.SCANNED
    assert not any(set(c) & {"build", "up", "run", "pull", "push"}
                   for c in tools.calls("docker"))


def test_timeout_on_one_image_does_not_stop_the_others(tmp_path, tools):
    tools.add("docker", docker_rules(images={"slow:1": inspect_json("sha256:s"),
                                             "fast:1": inspect_json("sha256:f")}))
    tools.add("trivy", trivy_rules({"match": ["slow:1"], "delay": 5}))
    creport = scan_containers([tmp_path], options(images=["slow:1", "fast:1"],
                                                  discover=False, image_timeout=2))
    statuses = {r.target.reference: r.status for r in creport.images}
    assert statuses == {"slow:1": ImageStatus.TIMEOUT, "fast:1": ImageStatus.SCANNED}
    assert container_scan_incomplete(creport)


def test_trivy_scan_end_to_end_and_cache(tmp_path, tools):
    tools.add("docker", docker_rules(images={"web:1": inspect_json(
        "sha256:w", layers=["sha256:base1", "sha256:base2", "sha256:app1"],
        workdir="/app")}))
    tools.add("trivy", trivy_rules())
    first = scan_containers([tmp_path], options(images=["web:1"], discover=False))
    result = first.images[0]
    assert result.status == ImageStatus.SCANNED and not result.cached
    assert first.scanner.version == "0.60.0"
    assert first.scanner.database_updated == "2026-12-23T00:00:00Z"
    origins = {f.vuln_id: f.origin for f in result.findings}
    assert origins["CVE-2024-21538"] == "bundled-tool"     # npm bundled with Node
    assert origins["GHSA-xxxx-yyyy-zzzz"] == "app-dependency"
    assert origins["CVE-2026-0001"] == "os-package"
    image_calls = [c for c in tools.calls("trivy") if "image" in c]
    assert "--image-src" in image_calls[0] and "docker" in image_calls[0]
    output_path = Path(image_calls[0][image_calls[0].index("--output") + 1])
    assert not output_path.exists() and not output_path.parent.exists()  # cleaned up

    second = scan_containers([tmp_path], options(images=["web:1"], discover=False))
    assert second.images[0].cached
    assert len([c for c in tools.calls("trivy") if "image" in c]) == 1


def test_offline_excludes_scout_and_passes_trivy_offline_flags(tmp_path, tools):
    tools.add("docker", docker_rules(scout=SCOUT_VERSION,
                                     images={"web:1": inspect_json("sha256:w")}))
    creport = scan_containers([tmp_path], options(images=["web:1"], discover=False,
                                                  offline=True))
    assert creport.missing_tool is not None             # Scout is not offline-capable
    assert any("needs the network" in w for w in creport.warnings)
    tools.add("trivy", trivy_rules())
    scan_containers([tmp_path], options(images=["web:1"], discover=False, offline=True))
    call = [c for c in tools.calls("trivy") if "image" in c][0]
    assert "--offline-scan" in call and "--skip-db-update" in call


def test_require_container_scan_exit_codes(tmp_path, tools, monkeypatch, capsys):
    tools.add("docker", docker_rules(images={"web:1": inspect_json("sha256:w")}))
    tools.add("trivy", trivy_rules())
    for extra, code in (([], 0), (["--fail-on-vuln", "--min-severity", "CRITICAL"], 1)):
        monkeypatch.setattr("sys.argv", ["checkdeps", "--image", "web:1",
                                         "--require-container-scan", "--format", "json",
                                         *extra])
        assert run_main() == code
        data = json.loads(capsys.readouterr().out)
        assert data["containers"]["images"][0]["status"] == "scanned"
        assert data["containers"]["scanner"]["id"] == "trivy"
        assert "CVE-2026-0001" not in data["containers"]["advisories"] or not extra
    monkeypatch.setattr("sys.argv", ["checkdeps", "--image", "missing:1", "--format", "list",
                                     "--require-container-scan", "--offline"])
    with pytest.raises(SystemExit) as exc:
        checkdeps.main()
    assert exc.value.code == 1
    assert "[image-unscanned] missing:1" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# 22.5 Hints
# ---------------------------------------------------------------------------


def test_freshness_and_outdated_container(tmp_path, tools):
    tools.add("docker", docker_rules(
        {"match": ["buildx", "imagetools", "inspect", "minio:latest"],
         "stdout": {"digest": "sha256:remote-index", "manifests": [
             {"digest": "sha256:remote-amd64",
              "platform": {"architecture": "amd64", "os": "linux"}}]}},
        {"match": ["inspect", "--type", "container", "shop-minio-1"],
         "stdout": [{"Image": "sha256:older"}]},
        images={"minio:latest": inspect_json("sha256:local", ["minio@sha256:local-index"])},
    ))
    tools.add("trivy", trivy_rules(payload=json.dumps({"Results": []})))
    target_opts = options(images=["minio:latest"], discover=False, check_freshness=True)
    creport = scan_containers([tmp_path], target_opts)
    result = creport.images[0]
    assert result.hints["freshness"]["status"] == "newer_published"
    assert "docker pull minio:latest" in result.hints["freshness"]["message"]
    # Containers are compared by image ID (explicit images have no container).
    result.target.container_name = "shop-minio-1"
    result.target.service = "minio"
    checkdeps.check_running_container(checkdeps.find_docker(), result)
    assert result.hints["running_container_outdated"] is True
    assert "docker compose up -d minio" in result.hints["running_container_message"]


@pytest.mark.parametrize("tag, version, variant", [
    ("1.27-alpine", [1, 27], "alpine"), ("16-3.4", [16], "3.4"),
    ("3.13-management", [3, 13], "management"), ("21-jre-jammy", [21], "jre-jammy"),
])
def test_tag_tracks(tag, version, variant):
    track = parse_tag_track(tag)
    assert (track.version, track.variant) == (version, variant)
    assert track.tag() == tag


def test_floating_tags_are_not_probed(tools):
    tools.add("docker", docker_rules())
    candidates, note, _ = checkdeps.suggest_tags(checkdeps.find_docker(), "minio:latest", {})
    assert candidates == [] and note == checkdeps.FLOATING_TAG
    assert not any("imagetools" in c for c in tools.calls("docker"))


def test_tag_probing_stops_after_two_misses_and_never_crosses_major(tmp_path, tools):
    existing = ["nginx:1.28-alpine", "nginx:1.29-alpine", "nginx:1.29-alpine-slim"]
    rules = [{"match": ["imagetools", ref], "stdout": {"digest": "sha256:" + ref}}
             for ref in existing]
    rules.append({"match": ["imagetools"], "stderr": "ERROR: not found", "exit_code": 1})
    tools.add("docker", docker_rules(*rules, images={
        "nginx:1.27-alpine": inspect_json("sha256:n")}))
    tools.add("trivy", trivy_rules(payload=json.dumps({"Results": []})))
    creport = scan_containers([tmp_path], options(images=["nginx:1.27-alpine"],
                                                  discover=False, suggest_tags="minor"))
    hints = creport.images[0].hints
    kinds = [(c["reference"], c["kind"]) for c in hints["tag_candidates"]]
    assert kinds == [("nginx:1.28-alpine", "same-variant"),
                     ("nginx:1.29-alpine", "same-variant"),
                     ("nginx:1.29-alpine-slim", "slimmer-variant")]
    probed = [c[c.index("inspect") + 1] for c in tools.calls("docker") if "imagetools" in c]
    assert "nginx:1.32-alpine" not in probed and "nginx:1.31-alpine" in probed
    assert all(c["scanned"] for c in hints["tag_candidates"])
    assert not any(c.startswith("nginx:2") for c in probed[:4])


def test_major_candidates_are_listed_not_scanned(tools):
    tools.add("docker", docker_rules(
        {"match": ["imagetools", "postgis/postgis:17-3.4"], "stdout": {"digest": "sha256:x"}},
        {"match": ["imagetools"], "stderr": "not found", "exit_code": 1}))
    candidates, _, _ = checkdeps.suggest_tags(checkdeps.find_docker(),
                                              "postgis/postgis:16-3.4", {})
    assert candidates == [{"reference": "postgis/postgis:17-3.4", "kind": "major"}]


def test_eol_mapping_cache_and_unmapped(monkeypatch):
    assert eol_candidates("node:20-alpine") == [("nodejs", ["20"])]
    assert eol_candidates("postgis/postgis:16-3.4") == [("postgresql", ["16"])]
    assert ("ubuntu", ["22.04"]) in eol_candidates("eclipse-temurin:21-jre-jammy")
    assert eol_candidates("cgr.dev/chainguard/minio:latest") == []
    assert eol_candidates("example/unknown:1.0") == []

    calls = []

    class Response:
        status_code = 200

        @staticmethod
        def json():
            return [{"cycle": "20", "eol": "2026-04-30"}, {"cycle": "24", "eol": "2028-04-30"}]

    monkeypatch.setattr(checkdeps.requests, "get",
                        lambda url, timeout: calls.append(url) or Response())
    cache: dict = {}
    result = ImageResult(ImageTarget("node:20-alpine", "explicit", "--image"))
    assert checkdeps.check_eol(result, cache, options()) is True
    assert result.hints["eol"] == [{"image": "node:20-alpine", "product": "nodejs",
                                    "cycle": "20", "eol": "2026-04-30", "reached": True}]
    again = ImageResult(ImageTarget("node:24-alpine", "explicit", "--image"))
    assert checkdeps.check_eol(again, cache, options()) is False   # cached answer
    assert again.hints["eol"][0]["reached"] is False
    assert calls == ["https://endoflife.date/api/nodejs.json"]
    skipped = ImageResult(ImageTarget("example/unknown:1.0", "explicit", "--image"))
    checkdeps.check_eol(skipped, cache, options())
    assert skipped.hints["eol"] is None


# ---------------------------------------------------------------------------
# 24 Acceptance: read-only, opt-in
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("args, allowed", [
    (["version", "--format", "{{.Server.Version}}"], True),
    (["compose", "-f", "a.yml", "--profile", "*", "config", "--format", "json"], True),
    (["image", "inspect", "x"], True),
    (["inspect", "--type", "container", "x"], True),
    (["buildx", "imagetools", "inspect", "x", "--format", "{{json .Manifest}}"], True),
    (["scout", "cves", "x", "--format", "sarif", "--output", "f"], True),
    (["scout", "sbom", "--format", "json", "--output", "f", "x"], True),
    (["build", "."], False), (["compose", "build"], False), (["compose", "up"], False),
    (["compose", "-f", "config", "up"], False), (["compose", "pull"], False),
    (["pull", "x"], False), (["run", "x"], False), (["rm", "x"], False),
    (["push", "x"], False), (["login"], False), (["image", "rm", "x"], False),
])
def test_docker_allow_list(args, allowed):
    assert docker_command_allowed(args) is allowed


def test_pull_only_with_pull_images():
    assert docker_command_allowed(["pull", "x"], allow_pull=True)
    with pytest.raises(checkdeps.ContainerCommandRefused):
        checkdeps.run_docker(checkdeps.ToolCommand(["docker"], "docker", "path"),
                             ["compose", "up"])


def test_full_run_only_uses_allowed_commands(tmp_path, tools, monkeypatch, capsys):
    """Acceptance 11, against the fake docker's invocation log."""
    root = make_compose_project(tmp_path / "shop")
    tools.add("docker", docker_rules(
        {"match": ["scout", "cves"], "output_flag": "--output",
         "payload": fixture_text("scout_postgres.sarif")},
        {"match": ["scout", "sbom"], "output_flag": "--output",
         "payload": fixture_text("scout_postgres_sbom.json")},
        {"match": ["buildx", "imagetools"], "stderr": "not found", "exit_code": 1},
        {"match": ["inspect", "--type", "container"], "exit_code": 1},
        scout=SCOUT_VERSION,
        compose={"name": "shop", "services": {
            "db": {"build": {"context": str(root / "db"), "dockerfile": "Dockerfile",
                             "target": "runtime"}, "image": "shop-db:local"},
            "web": {"image": "nginx:1.31-alpine"}}},
        images={"shop-db:local": inspect_json("sha256:db"),
                "postgres:16": inspect_json("sha256:pg"),
                "nginx:1.31-alpine": inspect_json("sha256:ng")}))
    monkeypatch.setattr(checkdeps.requests, "get",
                        lambda *a, **k: (_ for _ in ()).throw(checkdeps.requests.ConnectionError()))
    monkeypatch.setattr("sys.argv", [
        "checkdeps", "--containers-only", "--check-freshness", "--suggest-tags",
        "--check-eol", "--verbose", str(root)])
    with _no_exit():
        checkdeps.main()
    out = capsys.readouterr().out
    assert "shadowed" in out and "--show-shadowed" in out
    calls = tools.calls("docker")
    assert calls
    for argv in calls:
        assert docker_command_allowed(argv), argv


def test_plain_checkdeps_runs_no_docker_commands(tmp_path, tools, monkeypatch, capsys):
    """Acceptance 1."""
    tools.add("docker", docker_rules())
    report = ParseReport(dependencies=[checkdeps.Dependency("x", "1.0", "PyPI", "r.txt")])
    monkeypatch.setattr(checkdeps, "discover_and_parse", lambda *a, **k: report)
    monkeypatch.setattr(checkdeps, "query_osv", lambda *a, **k: {})
    monkeypatch.setattr("sys.argv", ["checkdeps", str(tmp_path)])
    with _no_exit():
        checkdeps.main()
    assert tools.calls("docker") == []
    assert "Container images" not in capsys.readouterr().out
