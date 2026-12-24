#!/usr/bin/env python3
"""
checkdeps - CVE vulnerability scanner for dependency manifests.

Supported files:
  pom.xml                        Maven (Java)
  build.gradle[.kts]             Gradle (Java)
  package.json + lockfiles       npm / Yarn / pnpm (Node.js)
  requirements.txt               pip (Python)
  Pipfile / Pipfile.lock         Pipenv (Python)
  pyproject.toml + uv.lock / poetry.lock   uv / Poetry / PEP 621 (Python)
  Cargo.toml / Cargo.lock        Cargo (Rust)
  go.mod                         Go modules

Every ecosystem is resolved by its own tooling wherever that is possible:
Maven and Gradle (project wrapper first) for Java, the npm/Yarn lockfile or
pnpm for JavaScript, uv/Poetry/Pipenv lockfiles for Python, Cargo.lock or
cargo for Rust, and go list for Go.  That means real versions -- inherited,
BOM-managed, property-driven, conflict-mediated -- and the transitive graph
that a manifest never names.  Only read-only dependency-inspection commands
are run: never a build, test, install or package step.

Static manifest parsing remains the fallback, and it is never fatal for a
tool to be missing: checkdeps says which tool, why it matters, and how to
install it on the platform it is running on, then scans what it can.

Python dependencies are extracted with a real PEP 508 parser: extras, version
specifiers and environment markers are kept as separate fields, names are
canonicalised per PEP 503 and versions are compared per PEP 440.  A version is
only ever reported when it is actually known -- there is no fallback version.

With --containers, the images a project builds and runs (Compose files,
Dockerfiles, --image) are scanned with an installed container scanner --
Trivy, Grype or Docker Scout -- and the findings are explained in the same
terms: origin, reachability (overwritten layers), fix availability.

Data source: OSV (https://osv.dev) -- free, no API key required.
"""

import argparse
import hashlib
import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from urllib.parse import urlsplit, unquote

import requests
from packaging.markers import InvalidMarker, Marker
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import (
    InvalidSdistFilename,
    InvalidWheelFilename,
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)
from packaging.version import InvalidVersion, Version
from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{}"
OSV_BATCH_LIMIT = 1000
OSV_FETCH_WORKERS = 20  # parallel vuln detail fetches

CACHE_DIR = Path.home() / ".checkDeps"
CACHE_FILE = CACHE_DIR / "cache.json"
CACHE_TTL = 2 * 24 * 3600  # 2 days in seconds

# GitHub Advisory Database uses MODERATE; normalise it to MEDIUM.
_SEVERITY_ALIASES = {"MODERATE": "MEDIUM"}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
SEVERITY_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "UNKNOWN": "dim",
}

console = Console()


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------

# A dependency records what the manifest actually said.  ``version`` is the
# *resolved* version -- an exact value that may be matched against advisory
# ranges -- and is ``None`` whenever no such value is known.  ``None`` is never
# replaced by a placeholder such as "0.0.0"; an unknown version makes the
# vulnerability match indeterminate, which is reported as such.


@dataclass
class Dependency:
    name: str                       # canonical distribution name (PEP 503)
    version: str | None             # resolved version, or None if unknown
    ecosystem: str
    source_file: str
    is_dev: bool = False
    extras: tuple = ()              # sorted; never affects name/version
    specifier: str | None = None    # full PEP 440 constraint, "" when absent
    marker: str | None = None       # PEP 508 environment marker
    direct_url: str | None = None   # "name @ url" direct reference
    line: int | None = None
    resolution: str | None = None   # how ``version`` was determined
    active: bool = True             # marker evaluated true for the target env
    raw: str | None = None
    resolver: str | None = None     # id of the resolver that produced this
    introduced_by: str | None = None    # the package that pulled this one in
    scope: str | None = None        # Maven scope / Gradle configuration
    direct: bool = True             # declared by the project, not pulled in
    artifact_type: str | None = None    # Maven <type>, e.g. jar / pom
    classifier: str | None = None       # Maven <classifier>, when present
    also_used_by: list = field(default_factory=list)  # further source files

    @property
    def resolved(self) -> bool:
        return self.version is not None

    @property
    def location(self) -> str:
        if self.line:
            return f"{self.source_file}:{self.line}"
        return self.source_file

    @property
    def sources(self) -> list:
        """Every manifest this exact package/version was found in."""
        return [self.source_file, *self.also_used_by]

    @property
    def display_name(self) -> str:
        if self.extras:
            return "{}[{}]".format(self.name, ",".join(self.extras))
        return self.name

    @property
    def vulnerability_match(self) -> str:
        """How this record is treated by the matching stage."""
        if not self.active:
            return "skipped"
        if self.version is None:
            return "indeterminate"
        return "attempted"


@dataclass
class ParseIssue:
    kind: str            # parse_error | unresolved_version | ...
    severity: str        # error | warning
    message: str
    source_file: str
    line: int | None = None
    raw: str | None = None

    @property
    def location(self) -> str:
        if self.line:
            return f"{self.source_file}:{self.line}"
        return self.source_file

    @property
    def vulnerability_match(self) -> str:
        return "not_attempted" if self.kind == "parse_error" else "indeterminate"


@dataclass
class ParseReport:
    """Everything a manifest yielded: records, skipped records and problems."""

    dependencies: list = field(default_factory=list)  # active, scannable
    inactive: list = field(default_factory=list)      # marker evaluated false
    issues: list = field(default_factory=list)

    # One record per manifest resolved or parsed -- what the presentation
    # layer renders, and what JSON output serialises.
    records: list = field(default_factory=list)

    def merge(self, other: "ParseReport") -> None:
        self.dependencies.extend(other.dependencies)
        self.inactive.extend(other.inactive)
        self.issues.extend(other.issues)
        self.records.extend(other.records)

    @property
    def errors(self) -> list:
        return [i for i in self.issues if i.severity == "error"]

    @property
    def unresolved(self) -> list:
        return [d for d in self.dependencies if not d.resolved]


@dataclass
class Vulnerability:
    vuln_id: str
    summary: str
    severity: str
    cvss_score: object  # float or None
    aliases: list = field(default_factory=list)
    published: str = ""
    fixed_versions: list = field(default_factory=list)
    next_safe_version: str | None = None




# ---------------------------------------------------------------------------
# Platform detection
# ---------------------------------------------------------------------------

# Telling somebody "mvn not found" is not help.  Telling them the one command
# that installs Maven on the machine they are actually sitting at is.  That
# needs three facts: the platform, the package manager present on it, and a
# maintained mapping from tool to package.  Nothing here ever installs
# anything -- checkdeps only explains.


class Platform:
    WINDOWS = "windows"
    MACOS = "macos"
    LINUX = "linux"
    OTHER = "other"


PLATFORM_NAMES = {
    Platform.WINDOWS: "Windows",
    Platform.MACOS: "macOS",
    Platform.LINUX: "Linux",
    Platform.OTHER: "this platform",
}


def detect_platform() -> str:
    if sys.platform == "win32":
        return Platform.WINDOWS
    if sys.platform == "darwin":
        return Platform.MACOS
    if sys.platform.startswith("linux"):
        return Platform.LINUX
    return Platform.OTHER


OS_RELEASE_PATH = "/etc/os-release"


def read_os_release(path: str = OS_RELEASE_PATH) -> dict:
    """
    Parse /etc/os-release into a dict, or return {} if it cannot be read.

    Absent or unreadable means the distribution is unknown, and unknown is
    reported as unknown -- never guessed at.
    """
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return {}
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def linux_distribution(path: str = OS_RELEASE_PATH) -> tuple:
    """Return (id, [id_like...], pretty name) for the running Linux system."""
    values = read_os_release(path)
    distro_id = (values.get("ID") or "").strip().lower()
    like = [item for item in (values.get("ID_LIKE") or "").lower().split() if item]
    pretty = values.get("PRETTY_NAME") or values.get("NAME") or ""
    return distro_id, like, pretty


# ---------------------------------------------------------------------------
# Package manager detection
# ---------------------------------------------------------------------------

# Installer strategy ids.  These are the keys tools register instructions
# against, so they are part of the registry's contract.
WINGET = "winget"
CHOCO = "choco"
SCOOP = "scoop"
BREW = "brew"
APT = "apt"
DNF = "dnf"
PACMAN = "pacman"
ZYPPER = "zypper"
APK = "apk"


@dataclass
class PackageManager:
    id: str
    display_name: str
    executable: str
    platform: str
    distributions: tuple = ()   # Linux ID / ID_LIKE values this belongs to


PACKAGE_MANAGERS = [
    PackageManager(WINGET, "winget", "winget", Platform.WINDOWS),
    PackageManager(CHOCO, "Chocolatey", "choco", Platform.WINDOWS),
    PackageManager(SCOOP, "Scoop", "scoop", Platform.WINDOWS),
    PackageManager(BREW, "Homebrew", "brew", Platform.MACOS),
    PackageManager(APT, "APT", "apt-get", Platform.LINUX,
                   ("debian", "ubuntu", "linuxmint", "raspbian", "pop")),
    PackageManager(DNF, "DNF", "dnf", Platform.LINUX,
                   ("fedora", "rhel", "centos", "rocky", "almalinux")),
    PackageManager(PACMAN, "pacman", "pacman", Platform.LINUX,
                   ("arch", "manjaro", "endeavouros")),
    PackageManager(ZYPPER, "zypper", "zypper", Platform.LINUX,
                   ("opensuse", "suse", "sles", "opensuse-leap",
                    "opensuse-tumbleweed")),
    PackageManager(APK, "apk", "apk", Platform.LINUX, ("alpine",)),
]

PACKAGE_MANAGERS_BY_ID = {manager.id: manager for manager in PACKAGE_MANAGERS}


def _executable_exists(name: str) -> bool:
    return shutil.which(name) is not None


def detect_package_manager(platform: str | None = None,
                           os_release_path: str = OS_RELEASE_PATH
                           ) -> PackageManager | None:
    """
    The package manager to give instructions for, or None.

    Only managers that are actually installed are ever returned: recommending
    ``brew install`` to somebody without Homebrew is the same dead end as
    recommending nothing.  On Linux the distribution's own manager is
    preferred, and when the distribution cannot be identified checkdeps does
    not guess it -- it simply looks at which manager is on PATH.
    """
    platform = platform or detect_platform()
    candidates = [m for m in PACKAGE_MANAGERS if m.platform == platform]
    if not candidates:
        return None

    if platform == Platform.LINUX:
        distro_id, like, _ = linux_distribution(os_release_path)
        known = [name for name in [distro_id, *like] if name]
        preferred = [
            manager for manager in candidates
            if any(name in manager.distributions for name in known)
        ]
        # Distribution-matched managers first, then any other installed one.
        candidates = preferred + [m for m in candidates if m not in preferred]

    for manager in candidates:
        if _executable_exists(manager.executable):
            return manager
    return None


def describe_platform(platform: str | None = None,
                      os_release_path: str = OS_RELEASE_PATH) -> str:
    """One line naming the platform, including the distribution when known."""
    platform = platform or detect_platform()
    if platform != Platform.LINUX:
        return PLATFORM_NAMES[platform]
    _, _, pretty = linux_distribution(os_release_path)
    return f"Linux: {pretty}" if pretty else "Linux"


# ---------------------------------------------------------------------------
# Tool installation registry
# ---------------------------------------------------------------------------

# Installation commands are user-facing instructions, so they live in one
# maintained table rather than being assembled from package names at the call
# site.  A combination that is not listed here is not guessed at: the tool's
# own installation page is offered instead.


@dataclass
class ToolDefinition:
    id: str
    display_name: str
    executables: tuple            # PATH commands that mean "installed"
    purpose: str                  # why checkdeps wants it, in one sentence
    homepage: str                 # official installation instructions
    installers: dict = field(default_factory=dict)   # installer id -> command
    generic_command: str | None = None   # platform-independent, when there is one

    @property
    def command(self) -> str:
        return self.executables[0] if self.executables else self.id


TOOLS = {
    "maven": ToolDefinition(
        id="maven",
        display_name="Maven",
        executables=("mvn",),
        purpose="resolve the exact versions a pom.xml selects, including "
                "parent-, BOM- and dependencyManagement-supplied versions and "
                "the whole transitive graph",
        homepage="https://maven.apache.org/install.html",
        installers={
            WINGET: "winget install --id Apache.Maven -e",
            CHOCO: "choco install maven",
            SCOOP: "scoop install maven",
            BREW: "brew install maven",
            APT: "sudo apt install maven",
            DNF: "sudo dnf install maven",
            PACMAN: "sudo pacman -S maven",
            ZYPPER: "sudo zypper install maven",
            APK: "sudo apk add maven",
        },
    ),
    "gradle": ToolDefinition(
        id="gradle",
        display_name="Gradle",
        executables=("gradle",),
        purpose="ask Gradle for the dependency graph it resolves, rather than "
                "trying to evaluate build scripts statically",
        homepage="https://gradle.org/install/",
        installers={
            WINGET: "winget install --id Gradle.Gradle -e",
            CHOCO: "choco install gradle",
            SCOOP: "scoop install gradle",
            BREW: "brew install gradle",
            APT: "sudo apt install gradle",
            DNF: "sudo dnf install gradle",
            PACMAN: "sudo pacman -S gradle",
        },
    ),
    "npm": ToolDefinition(
        id="npm",
        display_name="npm",
        executables=("npm",),
        purpose="read the installed dependency tree of a Node.js project",
        homepage="https://nodejs.org/en/download",
        installers={
            WINGET: "winget install --id OpenJS.NodeJS.LTS -e",
            CHOCO: "choco install nodejs-lts",
            SCOOP: "scoop install nodejs-lts",
            BREW: "brew install node",
            APT: "sudo apt install nodejs npm",
            DNF: "sudo dnf install nodejs npm",
            PACMAN: "sudo pacman -S nodejs npm",
            ZYPPER: "sudo zypper install nodejs npm",
            APK: "sudo apk add nodejs npm",
        },
    ),
    "pnpm": ToolDefinition(
        id="pnpm",
        display_name="pnpm",
        executables=("pnpm",),
        purpose="resolve a pnpm workspace, whose pnpm-lock.yaml only pnpm "
                "itself can interpret reliably",
        homepage="https://pnpm.io/installation",
        installers={
            WINGET: "winget install --id pnpm.pnpm -e",
            CHOCO: "choco install pnpm",
            SCOOP: "scoop install pnpm",
            BREW: "brew install pnpm",
        },
        generic_command="npm install -g pnpm",
    ),
    "yarn": ToolDefinition(
        id="yarn",
        display_name="Yarn",
        executables=("yarn",),
        purpose="resolve a Yarn project whose lockfile checkdeps cannot read "
                "on its own",
        homepage="https://yarnpkg.com/getting-started/install",
        installers={
            WINGET: "winget install --id Yarn.Yarn -e",
            CHOCO: "choco install yarn",
            SCOOP: "scoop install yarn",
            BREW: "brew install yarn",
        },
        generic_command="npm install -g yarn",
    ),
    "uv": ToolDefinition(
        id="uv",
        display_name="uv",
        executables=("uv",),
        purpose="produce the uv.lock that pins every version this project "
                "resolves to",
        homepage="https://docs.astral.sh/uv/getting-started/installation/",
        installers={
            WINGET: "winget install --id astral-sh.uv -e",
            CHOCO: "choco install uv",
            SCOOP: "scoop install uv",
            BREW: "brew install uv",
        },
        generic_command="pipx install uv",
    ),
    "poetry": ToolDefinition(
        id="poetry",
        display_name="Poetry",
        executables=("poetry",),
        purpose="produce the poetry.lock that pins every version this project "
                "resolves to",
        homepage="https://python-poetry.org/docs/#installation",
        installers={
            CHOCO: "choco install poetry",
            SCOOP: "scoop install poetry",
            BREW: "brew install poetry",
        },
        generic_command="pipx install poetry",
    ),
    "pipenv": ToolDefinition(
        id="pipenv",
        display_name="Pipenv",
        executables=("pipenv",),
        purpose="produce the Pipfile.lock that pins every version this project "
                "resolves to",
        homepage="https://pipenv.pypa.io/en/latest/installation.html",
        installers={
            BREW: "brew install pipenv",
            APT: "sudo apt install pipenv",
            DNF: "sudo dnf install pipenv",
            PACMAN: "sudo pacman -S python-pipenv",
        },
        generic_command="pipx install pipenv",
    ),
    "cargo": ToolDefinition(
        id="cargo",
        display_name="Cargo",
        executables=("cargo",),
        purpose="read the resolved crate graph of a Rust project",
        homepage="https://www.rust-lang.org/tools/install",
        installers={
            WINGET: "winget install --id Rustlang.Rustup -e",
            CHOCO: "choco install rustup.install",
            SCOOP: "scoop install rustup",
            BREW: "brew install rustup",
            APT: "sudo apt install cargo",
            DNF: "sudo dnf install cargo",
            PACMAN: "sudo pacman -S rust",
        },
    ),
    "go": ToolDefinition(
        id="go",
        display_name="Go",
        executables=("go",),
        purpose="list the module versions Go actually selects, after minimal "
                "version selection and any replace directives",
        homepage="https://go.dev/doc/install",
        installers={
            WINGET: "winget install --id GoLang.Go -e",
            CHOCO: "choco install golang",
            SCOOP: "scoop install go",
            BREW: "brew install go",
            APT: "sudo apt install golang-go",
            DNF: "sudo dnf install golang",
            PACMAN: "sudo pacman -S go",
            ZYPPER: "sudo zypper install go",
            APK: "sudo apk add go",
        },
    ),
    # Container tooling.  Every command below was checked against the tool's
    # official installation page; package managers those pages do not list
    # (or list only after a multi-step repository setup) have no entry, and
    # the help points to the homepage instead.
    "docker": ToolDefinition(
        id="docker",
        display_name="Docker",
        executables=("docker",),
        purpose="list the images a Compose project builds and runs, and read "
                "the local images a container scanner inspects",
        homepage="https://docs.docker.com/get-docker/",
    ),
    "docker-scout": ToolDefinition(
        id="docker-scout",
        display_name="Docker Scout",
        executables=("docker",),
        purpose="find vulnerable OS packages and binaries inside container "
                "images (it is bundled with Docker Desktop)",
        homepage="https://docs.docker.com/scout/install/",
    ),
    "trivy": ToolDefinition(
        id="trivy",
        display_name="Trivy",
        executables=("trivy",),
        purpose="find vulnerable OS packages and binaries inside container "
                "images, matched locally against a downloaded database",
        homepage="https://trivy.dev/docs/latest/getting-started/installation/",
        installers={
            BREW: "brew install trivy",
            PACMAN: "sudo pacman -S trivy",
            ZYPPER: "sudo zypper install trivy",
        },
    ),
    "grype": ToolDefinition(
        id="grype",
        display_name="Grype",
        executables=("grype",),
        purpose="find vulnerable OS packages and binaries inside container "
                "images, matched locally against a downloaded database",
        homepage="https://oss.anchore.com/docs/installation/grype/",
        installers={
            WINGET: "winget install Anchore.Grype",
            SCOOP: "scoop install main/grype",
            BREW: "brew tap anchore/grype && brew install grype",
            PACMAN: "sudo pacman -S grype-bin",
        },
    ),
}


@dataclass
class InstallAdvice:
    """How to install one tool here: a command, or honest generic guidance."""

    tool: ToolDefinition
    platform: str
    package_manager: PackageManager | None
    command: str | None            # None when nothing confident can be offered
    homepage: str

    @property
    def source(self) -> str:
        if self.command is None:
            return "homepage"
        if self.package_manager and self.tool.installers.get(
                self.package_manager.id) == self.command:
            return self.package_manager.id
        return "generic"


def install_advice(tool_id: str, platform: str | None = None,
                   os_release_path: str = OS_RELEASE_PATH) -> InstallAdvice:
    """Work out the single best installation instruction for this machine."""
    tool = TOOLS[tool_id]
    platform = platform or detect_platform()
    manager = detect_package_manager(platform, os_release_path)

    command = None
    if manager is not None:
        command = tool.installers.get(manager.id)
    if command is None:
        # No registered command for this manager -- a platform-independent one
        # is still better than a guess, and no command at all beats a wrong one.
        command = tool.generic_command
    return InstallAdvice(tool, platform, manager, command, tool.homepage)


# ---------------------------------------------------------------------------
# PEP 440 / PEP 503 / PEP 508 helpers
# ---------------------------------------------------------------------------


def exact_pin(specifier) -> str | None:
    """
    Return the version a specifier pins exactly, or None.

    Only a lone ``==X.Y.Z`` or ``===X.Y.Z`` identifies a single version.  A
    range, wildcard (``==1.2.*``), compatible release (``~=``), exclusion or an
    empty specifier set leaves the version unknown, and unknown stays unknown.
    """
    if specifier is None:
        return None
    if isinstance(specifier, str):
        try:
            specifier = SpecifierSet(specifier)
        except InvalidSpecifier:
            return None
    specs = list(specifier)
    if len(specs) != 1:
        return None
    spec = specs[0]
    if spec.operator not in ("==", "==="):
        return None
    version = spec.version.strip()
    if "*" in version:
        return None
    try:
        Version(version)
    except InvalidVersion:
        # `===` allows an arbitrary string, but a non-PEP 440 value cannot be
        # compared against advisory ranges, so it is not a resolved version.
        return None
    return version


def version_in_specifier(version: str, specifier: str) -> bool:
    """PEP 440 containment test for advisory ranges. Never a string comparison."""
    try:
        return Version(version) in SpecifierSet(specifier, prereleases=True)
    except (InvalidVersion, InvalidSpecifier):
        return False


def _artifact_version(url: str, expected_name: str | None = None) -> str | None:
    """
    Extract the version from an immutable PyPI artifact URL (wheel or sdist).

    A branch or tag reference is mutable and yields None.
    """
    if not url:
        return None
    filename = unquote(urlsplit(url).path.rsplit("/", 1)[-1])
    if filename.endswith(".whl"):
        parser = parse_wheel_filename
    elif filename.endswith((".tar.gz", ".zip")):
        parser = parse_sdist_filename
    else:
        return None
    try:
        name, version = parser(filename)[:2]
    except (InvalidWheelFilename, InvalidSdistFilename, InvalidVersion, ValueError):
        return None
    if expected_name and canonicalize_name(name) != canonicalize_name(expected_name):
        return None
    return str(version)


# `extra` is only defined while resolving a distribution's optional
# dependencies. A requirements file has no such context, so a marker that
# depends on it cannot be decided here.
_QUOTED_STRING = re.compile(r"'[^']*'|\"[^\"]*\"")
_EXTRA_VARIABLE = re.compile(r"(?<![\w.])extra(?![\w.])")


def marker_is_active(marker, environment: dict | None) -> tuple:
    """
    Evaluate a PEP 508 marker against the target environment.

    Returns ``(active, note)``.  An undecidable marker keeps the requirement in
    the scan -- a scanner must not silently drop a package -- and explains why.
    """
    if marker is None:
        return True, None
    environment = environment or {}
    text = str(marker)
    if "extra" not in environment and _EXTRA_VARIABLE.search(
        _QUOTED_STRING.sub("''", text)
    ):
        return True, (
            "marker '{}' depends on `extra`, which a requirements file does not "
            "define; requirement kept".format(text)
        )
    try:
        return bool(marker.evaluate(environment or None)), None
    except Exception as e:  # undefined marker variable
        return True, "marker '{}' could not be evaluated ({}); requirement kept".format(
            text, e
        )


class VersionResolver:
    """
    Supplies exact versions from evidence outside the requirement itself:
    an installed environment, or constraint / lockfile pins.
    """

    def __init__(self, environment_versions: dict | None = None,
                 pinned: dict | None = None):
        self._environment = {
            canonicalize_name(k): v for k, v in (environment_versions or {}).items()
        }
        self._pinned = {canonicalize_name(k): v for k, v in (pinned or {}).items()}

    @classmethod
    def from_installed(cls) -> "VersionResolver":
        versions = {}
        for dist in importlib.metadata.distributions():
            try:
                name = dist.metadata["Name"]
                version = dist.version
            except Exception:
                continue
            if name and version:
                versions[canonicalize_name(name)] = version
        return cls(environment_versions=versions)

    def add_pin(self, name: str, version: str) -> None:
        self._pinned.setdefault(canonicalize_name(name), version)

    def environment_version(self, name: str) -> str | None:
        return self._environment.get(canonicalize_name(name))

    def pinned_version(self, name: str) -> str | None:
        return self._pinned.get(canonicalize_name(name))


# ---------------------------------------------------------------------------
# requirements.txt  (PEP 508)
# ---------------------------------------------------------------------------

# Per-requirement options carry no dependency information and are removed from
# the payload before it reaches the PEP 508 parser.
_PER_REQUIREMENT_OPTIONS = re.compile(
    r"(?:^|\s)--(?:hash|global-option|install-option|config-settings)"
    r"(?:[=\s]+\S+)?"
)

_INCLUDE_OPTIONS = {"-r", "--requirement"}
_CONSTRAINT_OPTIONS = {"-c", "--constraint"}
_EDITABLE_OPTIONS = {"-e", "--editable"}

# Global options: they configure pip, never a dependency.
_IGNORED_OPTIONS = {
    "-i", "--index-url", "--extra-index-url", "-f", "--find-links",
    "--no-index", "--no-binary", "--only-binary", "--prefer-binary",
    "--require-hashes", "--pre", "--trusted-host", "--use-feature",
    "--no-deps", "--proxy", "--cert", "--client-cert", "--src",
    "--no-build-isolation", "--use-pep517", "--check-build-dependencies",
}

_URL_SCHEMES = ("http://", "https://", "file://", "git+", "hg+", "svn+", "bzr+")


def _strip_comment(line: str) -> str:
    """Drop a `#` comment. A `#` glued to a word (e.g. `#egg=`) is not one."""
    return re.sub(r"(^|\s)#.*$", "", line)


def _logical_lines(text: str):
    """
    Yield ``(line_number, text)`` with backslash continuations joined.

    The number reported is the first physical line of the logical line, so
    error locations stay meaningful.
    """
    buffer = ""
    start = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        if start is None:
            start = lineno
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1]
            continue
        buffer += stripped
        yield start, buffer
        buffer = ""
        start = None
    if buffer:
        yield start, buffer


def _split_option(line: str) -> tuple:
    """Split an option line into ``(option, value)``."""
    if line.startswith("--"):
        if "=" in line:
            option, _, value = line.partition("=")
            return option.strip(), value.strip()
        parts = line.split(None, 1)
        return parts[0], (parts[1].strip() if len(parts) > 1 else "")
    # Short option: `-r file`, `-r=file` and `-rfile` are all accepted by pip.
    option = line[:2]
    value = line[2:].strip()
    if value.startswith("="):
        value = value[1:].strip()
    return option, value


def _egg_fragment(url: str) -> str | None:
    match = re.search(r"[#&]egg=([^&\s]+)", url)
    return match.group(1) if match else None


@dataclass
class _RawRequirement:
    requirement: Requirement
    source_file: str
    line: int
    raw: str
    is_constraint: bool


def _collect_requirements(path: Path, report: ParseReport, seen: set,
                          entries: list, is_constraint: bool) -> None:
    """Walk a requirements/constraints file and its includes, detecting cycles."""
    try:
        resolved_path = path.resolve()
    except OSError:
        resolved_path = path
    if resolved_path in seen:
        report.issues.append(
            ParseIssue("include_cycle", "warning",
                       "Circular include of {}; not re-read".format(path), str(path))
        )
        return
    seen.add(resolved_path)

    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as e:
        report.issues.append(
            ParseIssue("parse_error", "error",
                       "Could not read {}: {}".format(path, e), str(path))
        )
        return

    for lineno, logical in _logical_lines(text):
        line = _strip_comment(logical).strip()
        if not line:
            continue

        if line.startswith("-"):
            option, value = _split_option(line)
            if option in _INCLUDE_OPTIONS or option in _CONSTRAINT_OPTIONS:
                if not value:
                    report.issues.append(
                        ParseIssue("parse_error", "error",
                                   "{} without a file path".format(option),
                                   str(path), lineno, line)
                    )
                    continue
                target = (path.parent / value).expanduser()
                _collect_requirements(
                    target, report, seen, entries,
                    is_constraint or option in _CONSTRAINT_OPTIONS,
                )
                continue
            if option in _EDITABLE_OPTIONS:
                _handle_editable(value, path, lineno, line, report, is_constraint)
                continue
            if option in _IGNORED_OPTIONS:
                continue
            report.issues.append(
                ParseIssue("unsupported_option", "warning",
                           "Ignored unrecognised option {}".format(option),
                           str(path), lineno, line)
            )
            continue

        payload = _PER_REQUIREMENT_OPTIONS.sub("", line).strip()
        if not payload:
            continue

        if payload.startswith(_URL_SCHEMES):
            _handle_bare_url(payload, path, lineno, line, report, is_constraint)
            continue

        try:
            requirement = Requirement(payload)
        except InvalidRequirement as e:
            report.issues.append(
                ParseIssue("parse_error", "error",
                           "Invalid requirement: {}".format(e),
                           str(path), lineno, line)
            )
            continue
        entries.append(
            _RawRequirement(requirement, str(path), lineno, line, is_constraint)
        )


def _handle_editable(value: str, path: Path, lineno: int, raw: str,
                     report: ParseReport, is_constraint: bool) -> None:
    """An editable install only names a distribution when it carries `#egg=`."""
    if is_constraint or not value:
        return
    name = _egg_fragment(value)
    if not name:
        # A local editable path is the project under scan, not a dependency.
        if not value.startswith(_URL_SCHEMES):
            return
        report.issues.append(
            ParseIssue("unresolved_editable", "warning",
                       "Editable requirement has no distribution name (#egg=); "
                       "skipped", str(path), lineno, raw)
        )
        return
    report.dependencies.append(
        Dependency(
            name=canonicalize_name(name), version=None, ecosystem="PyPI",
            source_file=str(path), specifier="", direct_url=value,
            line=lineno, raw=raw,
        )
    )


def _handle_bare_url(payload: str, path: Path, lineno: int, raw: str,
                     report: ParseReport, is_constraint: bool) -> None:
    """A bare URL line names a distribution only if its filename identifies one."""
    if is_constraint:
        return
    filename = unquote(urlsplit(payload).path.rsplit("/", 1)[-1])
    name = _egg_fragment(payload)
    version = _artifact_version(payload)
    if name is None:
        try:
            if filename.endswith(".whl"):
                name = str(parse_wheel_filename(filename)[0])
            elif filename.endswith((".tar.gz", ".zip")):
                name = str(parse_sdist_filename(filename)[0])
        except Exception:
            name = None
    if name is None:
        report.issues.append(
            ParseIssue("unresolved_url", "warning",
                       "URL requirement carries no identifiable distribution "
                       "name; skipped", str(path), lineno, raw)
        )
        return
    report.dependencies.append(
        Dependency(
            name=canonicalize_name(name), version=version, ecosystem="PyPI",
            source_file=str(path), specifier="", direct_url=payload,
            line=lineno, resolution="artifact-url" if version else None, raw=raw,
        )
    )


def _dependency_from_requirement(entry: _RawRequirement, environment: dict,
                                 resolver: VersionResolver,
                                 report: ParseReport) -> Dependency:
    requirement = entry.requirement
    name = canonicalize_name(requirement.name)
    extras = tuple(sorted(requirement.extras))
    specifier = str(requirement.specifier)
    marker = str(requirement.marker) if requirement.marker else None

    active, note = marker_is_active(requirement.marker, environment)
    if note:
        report.issues.append(
            ParseIssue("marker_undecidable", "warning", note,
                       entry.source_file, entry.line, entry.raw)
        )

    # Evidence for an exact version, strongest first.  Extras take no part in
    # this: they only select optional dependencies of the distribution.
    version = resolver.environment_version(name)
    resolution = "environment" if version else None
    if version is None and requirement.url:
        version = _artifact_version(requirement.url, requirement.name)
        resolution = "artifact-url" if version else None
    if version is None:
        version = exact_pin(requirement.specifier)
        resolution = "exact-pin" if version else None
    if version is None:
        version = resolver.pinned_version(name)
        resolution = "constraint" if version else None

    return Dependency(
        name=name,
        version=version,
        ecosystem="PyPI",
        source_file=entry.source_file,
        extras=extras,
        specifier=specifier,
        marker=marker,
        direct_url=requirement.url,
        line=entry.line,
        resolution=resolution,
        active=active,
        raw=entry.raw,
    )


def parse_requirements_txt(path: Path, environment: dict | None = None,
                           resolver: VersionResolver | None = None) -> ParseReport:
    """
    Parse a requirements file into dependency records.

    Extras, specifier and marker are preserved as independent fields, the name
    is canonicalised per PEP 503, and the version is filled in only when it is
    actually known.
    """
    report = ParseReport()
    resolver = resolver or VersionResolver()
    entries: list = []
    _collect_requirements(Path(path), report, set(), entries, is_constraint=False)

    # Constraint files install nothing -- they only pin.  Collect their exact
    # pins first so they can resolve otherwise-unpinned requirements.
    for entry in entries:
        if not entry.is_constraint:
            continue
        active, _ = marker_is_active(entry.requirement.marker, environment)
        if not active:
            continue
        pin = exact_pin(entry.requirement.specifier)
        if pin:
            resolver.add_pin(entry.requirement.name, pin)

    for entry in entries:
        if entry.is_constraint:
            continue
        dep = _dependency_from_requirement(entry, environment or {}, resolver, report)
        if dep.active:
            report.dependencies.append(dep)
        else:
            report.inactive.append(dep)
    return report


# ---------------------------------------------------------------------------
# Other manifest parsers
# ---------------------------------------------------------------------------


def _read_error(path: Path, exc: Exception) -> ParseReport:
    return ParseReport(
        issues=[ParseIssue("parse_error", "error",
                           "Could not parse {}: {}".format(path, exc), str(path))]
    )


def _strip_semver_range(version: str) -> str | None:
    """
    Reduce an npm / Cargo range to the concrete version it names, or None.

    A pure wildcard, a dist-tag or a non-registry reference names no version,
    and no version is exactly what gets reported.
    """
    version = version.strip()
    if not version or version in ("*", "x", "X", "latest", "next"):
        return None
    if version.startswith(("file:", "link:", "workspace:", "npm:", "git", "http")):
        return None
    version = re.sub(r"^[\^~>=<]+\s*", "", version).strip()
    parts = version.split()
    version = parts[0].strip() if parts else ""
    if not version or set(version) <= {"*", "x", "X", "."}:
        return None
    return version


def parse_package_json(path: Path) -> ParseReport:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception as e:
        return _read_error(path, e)

    report = ParseReport()
    sections = [
        ("dependencies", False),
        ("devDependencies", True),
        ("peerDependencies", False),
        ("optionalDependencies", False),
    ]
    for section, is_dev in sections:
        for name, version_spec in data.get(section, {}).items():
            if not isinstance(version_spec, str):
                continue
            version = _strip_semver_range(version_spec)
            report.dependencies.append(
                Dependency(name, version, "npm", str(path), is_dev=is_dev,
                           specifier=version_spec,
                           resolution="semver-range" if version else None)
            )
    return report


def parse_pom_xml(path: Path) -> ParseReport:
    try:
        tree = ET.parse(path)
    except Exception as e:
        return _read_error(path, e)

    root = tree.getroot()
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}")[0] + "}"

    # Collect <properties> for ${placeholder} resolution
    props: dict = {}
    for prop_block in root.iter(f"{ns}properties"):
        for child in prop_block:
            tag = child.tag.replace(ns, "")
            if child.text:
                props[tag] = child.text.strip()

    def resolve(text: str) -> str:
        for key, val in props.items():
            text = text.replace("${" + key + "}", val)
        return text

    report = ParseReport()
    for dep in root.iter(f"{ns}dependency"):
        group = dep.find(f"{ns}groupId")
        artifact = dep.find(f"{ns}artifactId")
        version_el = dep.find(f"{ns}version")
        scope_el = dep.find(f"{ns}scope")

        if group is None or artifact is None:
            continue

        version = None
        if version_el is not None and version_el.text:
            version = resolve(version_el.text.strip()) or None
            if version and version.startswith("${"):
                version = None  # unresolvable placeholder

        scope = (
            scope_el.text.strip().lower()
            if scope_el is not None and scope_el.text
            else "compile"
        )
        is_dev = scope in ("test", "provided")
        name = f"{group.text.strip()}:{artifact.text.strip()}"
        report.dependencies.append(
            Dependency(name, version, "Maven", str(path), is_dev=is_dev,
                       resolution="manifest" if version else None,
                       scope=scope)
        )
    return report



def parse_pipfile_lock(path: Path, environment: dict | None = None,
                       resolver: VersionResolver | None = None) -> ParseReport:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception as e:
        return _read_error(path, e)

    resolver = resolver or VersionResolver()
    report = ParseReport()
    for section, is_dev in [("default", False), ("develop", True)]:
        for name, info in data.get(section, {}).items():
            if not isinstance(info, dict):
                continue
            canonical = canonicalize_name(name)
            spec = info.get("version") or ""
            version = exact_pin(spec) if spec else None
            resolution = "lockfile" if version else None
            if version is None:
                version = resolver.environment_version(canonical)
                resolution = "environment" if version else None

            marker_text = info.get("markers")
            active, note = _marker_from_text(marker_text, environment, report,
                                             str(path), None, marker_text)
            dep = Dependency(canonical, version, "PyPI", str(path),
                             is_dev=is_dev, specifier=spec, marker=marker_text,
                             resolution=resolution, active=active)
            (report.dependencies if active else report.inactive).append(dep)
    return report


def _marker_from_text(text, environment: dict | None, report: ParseReport,
                      source_file: str, line, raw) -> tuple:
    """Evaluate a marker given as a plain string, recording any problem."""
    if not text:
        return True, None
    try:
        marker = Marker(text)
    except InvalidMarker as e:
        report.issues.append(
            ParseIssue("marker_undecidable", "warning",
                       "Invalid marker {!r} ({}); requirement kept".format(text, e),
                       source_file, line, raw)
        )
        return True, None
    active, note = marker_is_active(marker, environment)
    if note:
        report.issues.append(
            ParseIssue("marker_undecidable", "warning", note, source_file, line, raw)
        )
    return active, note


def _pep440_version(spec) -> str | None:
    """Resolve a PEP 440 specifier or a bare version string to an exact version."""
    if not isinstance(spec, str):
        return None
    spec = spec.strip()
    if not spec or spec == "*":
        return None
    pin = exact_pin(spec)
    if pin:
        return pin
    if spec[0] in "^~<>=!*":
        return None  # a range names no single version
    # Poetry and Pipfile allow a bare version, which means that exact version.
    try:
        Version(spec)
    except InvalidVersion:
        return None
    return spec


def parse_pipfile(path: Path, environment: dict | None = None,
                  resolver: VersionResolver | None = None) -> ParseReport:
    lock_path = path.parent / "Pipfile.lock"
    if lock_path.exists():
        return parse_pipfile_lock(lock_path, environment, resolver)
    try:
        import tomllib
        data = tomllib.loads(path.read_text(encoding="utf-8-sig"))
    except Exception as e:
        return _read_error(path, e)

    resolver = resolver or VersionResolver()
    report = ParseReport()
    for section, is_dev in [("packages", False), ("dev-packages", True)]:
        for name, spec in data.get(section, {}).items():
            canonical = canonicalize_name(name)
            marker_text = None
            if isinstance(spec, str):
                raw = spec
            elif isinstance(spec, dict):
                raw = spec.get("version")
                marker_text = spec.get("markers")
            else:
                raw = None
            version = resolver.environment_version(canonical)
            resolution = "environment" if version else None
            if version is None:
                version = _pep440_version(raw)
                resolution = "exact-pin" if version else None

            active, _ = _marker_from_text(marker_text, environment, report,
                                          str(path), None, marker_text)
            dep = Dependency(canonical, version, "PyPI", str(path),
                             is_dev=is_dev,
                             specifier=raw if isinstance(raw, str) else None,
                             marker=marker_text, resolution=resolution,
                             active=active)
            (report.dependencies if active else report.inactive).append(dep)
    return report


def parse_pyproject_toml(path: Path, environment: dict | None = None,
                         resolver: VersionResolver | None = None) -> ParseReport:
    try:
        import tomllib
        data = tomllib.loads(path.read_text(encoding="utf-8-sig"))
    except Exception as e:
        return _read_error(path, e)

    resolver = resolver or VersionResolver()
    report = ParseReport()

    # PEP 621 / setuptools style: plain PEP 508 requirement strings.
    project = data.get("project", {})
    pep621 = list(project.get("dependencies", []) or [])
    optional = project.get("optional-dependencies", {})
    if isinstance(optional, dict):
        for group in optional.values():
            pep621.extend(group or [])
    for spec in pep621:
        if not isinstance(spec, str):
            continue
        try:
            requirement = Requirement(spec)
        except InvalidRequirement as e:
            report.issues.append(
                ParseIssue("parse_error", "error",
                           "Invalid requirement: {}".format(e), str(path), raw=spec)
            )
            continue
        entry = _RawRequirement(requirement, str(path), None, spec, False)
        dep = _dependency_from_requirement(entry, environment or {}, resolver, report)
        (report.dependencies if dep.active else report.inactive).append(dep)

    # Poetry style: a bare version is exact; `^`, `~` and ranges are not.
    poetry = data.get("tool", {}).get("poetry", {})
    for section, is_dev in [("dependencies", False), ("dev-dependencies", True)]:
        for name, spec in poetry.get(section, {}).items():
            if name.lower() == "python":
                continue
            if isinstance(spec, str):
                raw = spec
            elif isinstance(spec, dict):
                raw = spec.get("version")
            else:
                raw = None
            canonical = canonicalize_name(name)
            version = resolver.environment_version(canonical)
            resolution = "environment" if version else None
            if version is None:
                version = _pep440_version(raw)
                resolution = "exact-pin" if version else None
            report.dependencies.append(
                Dependency(canonical, version, "PyPI", str(path),
                           is_dev=is_dev,
                           specifier=raw if isinstance(raw, str) else None,
                           resolution=resolution)
            )
    return report


def parse_cargo_toml(path: Path) -> ParseReport:
    try:
        import tomllib
        data = tomllib.loads(path.read_text(encoding="utf-8-sig"))
    except Exception as e:
        return _read_error(path, e)

    report = ParseReport()
    for section, is_dev in [
        ("dependencies", False),
        ("dev-dependencies", True),
        ("build-dependencies", False),
    ]:
        for name, spec in data.get(section, {}).items():
            if isinstance(spec, str):
                raw = spec
            elif isinstance(spec, dict):
                raw = spec.get("version")
            else:
                continue
            version = _strip_semver_range(raw) if isinstance(raw, str) else None
            report.dependencies.append(
                Dependency(name, version, "crates.io", str(path), is_dev=is_dev,
                           specifier=raw if isinstance(raw, str) else None,
                           resolution="semver-range" if version else None)
            )
    return report


def parse_go_mod(path: Path) -> ParseReport:
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except Exception as e:
        return _read_error(path, e)

    report = ParseReport()
    in_require = False
    for lineno, raw in enumerate(lines, 1):
        line = raw.split("//")[0].strip()
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if in_require or line.startswith("require "):
            clean = line.removeprefix("require ").strip()
            parts = clean.split()
            if len(parts) >= 2:
                report.dependencies.append(
                    Dependency(parts[0], parts[1].lstrip("v"), "Go", str(path),
                               line=lineno, resolution="manifest")
                )
    return report




# ---------------------------------------------------------------------------
# Native resolution framework
# ---------------------------------------------------------------------------

# A manifest states intent; the ecosystem's own tooling states what was
# actually selected.  Every ecosystem therefore registers a profile with an
# ordered list of resolvers, and each resolver answers one question: "can you
# produce the resolved graph for this project right now?"  When none can, the
# static parser still runs -- an absent tool degrades the answer, it never
# fails the scan.


class ToolErrorKind:
    """Why a resolver could not produce a graph.  Never collapsed into one."""

    TOOL_NOT_FOUND = "TOOL_NOT_FOUND"
    TOOL_VERSION_TOO_OLD = "TOOL_VERSION_TOO_OLD"
    TOOL_EXECUTION_FAILED = "TOOL_EXECUTION_FAILED"
    RESOLUTION_FAILED = "RESOLUTION_FAILED"
    OUTPUT_INVALID = "OUTPUT_INVALID"
    TIMEOUT = "TIMEOUT"


DEFAULT_RESOLVER_TIMEOUT = 300     # seconds, per resolver invocation


@dataclass
class MissingTool:
    """
    A tool checkdeps wanted and could not use.

    Deliberately data, not a message: resolvers never print.  The presentation
    layer turns this into platform-aware help, and JSON output serialises the
    same record.
    """

    tool_id: str
    command: str
    resolver: str
    project: str
    required_for: str
    fallback: str                       # what checkdeps did instead
    kind: str = ToolErrorKind.TOOL_NOT_FOUND
    found_version: str | None = None
    required_version: str | None = None
    next_step: str | None = None        # a project command to run once installed

    @property
    def tool(self) -> ToolDefinition:
        return TOOLS[self.tool_id]


@dataclass
class ToolCommand:
    argv: list           # executable plus fixed arguments -- never a shell string
    display: str         # what to show the user
    source: str          # "wrapper" | "path"
    version: str | None = None


@dataclass
class Resolution:
    """The outcome of one resolver attempt."""

    dependencies: list = field(default_factory=list)
    resolver_id: str = ""
    resolver_label: str = ""
    command: ToolCommand | None = None
    error: str | None = None       # a ToolErrorKind value when it went wrong
    reason: str | None = None      # one concise line explaining the failure
    output: str = ""               # captured tool log, shown only with --verbose
    missing_tool: MissingTool | None = None
    diagnostics: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.error is None


def find_project_wrapper(project_dir: Path, names) -> Path | None:
    """
    Look for a project-local wrapper script, searching upwards.

    A wrapper pins the tool version the project itself expects, so it beats
    whatever is on PATH.  The search walks up because multi-module builds keep
    one wrapper at the reactor/root project, not beside every module.
    """
    if not names:
        return None
    try:
        directory = project_dir.resolve()
    except OSError:
        directory = project_dir
    for parent in [directory, *directory.parents]:
        for name in names:
            candidate = parent / name
            if candidate.is_file():
                return candidate
    return None


def run_tool(argv: list, cwd: Path, timeout: int,
             environment: dict | None = None,
             encoding: str | None = None) -> tuple:
    """
    Run an external tool safely and classify anything that goes wrong.

    Returns ``(process, error_kind, reason)`` with exactly one of ``process``
    or ``error_kind`` set.  Arguments are always a list -- never a shell
    string -- so paths containing spaces need no quoting and nothing the
    project controls can be interpreted as a command.

    ``encoding`` defaults to the locale's; container tools pass ``"utf-8"``
    because their output is UTF-8 whatever the Windows code page says.
    """
    child_environment = None
    if environment:
        child_environment = {**os.environ, **environment}
    try:
        process = subprocess.run(
            argv,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding=encoding,
            errors="replace",
            timeout=timeout,
            check=False,
            env=child_environment,
        )
    except subprocess.TimeoutExpired:
        return None, ToolErrorKind.TIMEOUT, f"no result within {timeout}s"
    except OSError as exc:
        # A wrapper that will not start says nothing about the project, so this
        # is reported as an absent tool rather than a broken project.
        return None, ToolErrorKind.TOOL_NOT_FOUND, f"could not start {argv[0]}: {exc}"
    return process, None, None


def tool_version(command: ToolCommand, argument: str = "--version",
                 timeout: int = 60) -> str | None:
    """The tool's own version string, or None if it will not report one."""
    process, error, _ = run_tool([*command.argv, argument], Path.cwd(), timeout)
    if error is not None or process.returncode != 0:
        return None
    for line in ((process.stdout or "") + (process.stderr or "")).splitlines():
        line = line.strip()
        if line:
            return line
    return None


def version_at_least(found: str | None, minimum: str) -> bool | None:
    """
    Compare two tool version strings, or None when ``found`` is unreadable.

    Unreadable is not "too old": a tool that reports its version in some shape
    checkdeps does not know still gets its chance to run.
    """
    if not found:
        return None
    match = re.search(r"(\d+(?:\.\d+)*)", found)
    if match is None:
        return None
    try:
        return Version(match.group(1)) >= Version(minimum)
    except InvalidVersion:
        return None


# Diagnostics quote whatever a build tool printed, and build tools print
# repository URLs.  Anything shaped like a credential is masked before it can
# reach a terminal, a log or a CI transcript.
_CREDENTIAL_PATTERNS = [
    (re.compile(r"(?P<scheme>[a-zA-Z][\w+.-]*://)[^/\s:@]+:[^/\s@]+@"),
     r"\g<scheme>***:***@"),
    # No leading \b: a secret is just as secret in -Dpassword=... as on its own.
    (re.compile(r"(?i)(authorization|token|password|passwd|secret|"
                r"api[_-]?key)\b(\s*[:=]\s*|\s+)(?:bearer\s+|basic\s+)?\S+"),
     r"\1\2***"),
    (re.compile(r"(?i)\bbearer\s+\S+"), "Bearer ***"),
]


def redact_secrets(text: str) -> str:
    """Mask credentials in anything a tool printed before it is displayed."""
    for pattern, replacement in _CREDENTIAL_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def json_objects(text: str) -> list:
    """
    Decode a stream of concatenated JSON objects.

    Several tools emit one object per project/module rather than a single
    document -- Maven with appendOutput, ``go list -json``, Yarn's NDJSON.
    """
    decoder = json.JSONDecoder()
    objects: list = []
    index, length = 0, len(text)
    while index < length:
        while index < length and text[index].isspace():
            index += 1
        if index >= length:
            break
        try:
            obj, index = decoder.raw_decode(text, index)
        except ValueError as exc:
            raise ValueError("tool output was not valid JSON") from exc
        objects.append(obj)
    if not objects:
        raise ValueError("tool produced no output to parse")
    return objects


@dataclass
class ResolutionContext:
    """Everything a resolver may look at before deciding it can run."""

    profile: "ResolverProfile"
    project_dir: Path
    files: dict                       # filename -> Path, for this project only
    options: "ScanOptions"

    def path(self, name: str) -> Path | None:
        return self.files.get(name)

    def has(self, *names) -> bool:
        return any(name in self.files for name in names)

    @property
    def timeout(self) -> int:
        return self.options.resolver_timeout


class Resolver:
    """
    One way to obtain a resolved dependency graph.

    Subclasses implement :meth:`triggers` (is this resolver relevant to the
    project at hand?) and :meth:`resolve`.  Those that drive an external
    executable declare ``tool_id`` so a missing one produces installation help
    instead of a shrug.
    """

    id = ""
    label = ""
    tool_id: str | None = None
    executables: tuple = ()
    windows_wrappers: tuple = ()
    posix_wrappers: tuple = ()
    minimum_version: str | None = None
    version_argument = "--version"
    supersedes: tuple = ()             # manifests this replaces when it succeeds
    required_for = "the resolved dependency graph"
    next_step: str | None = None       # command that would make this work

    @property
    def needs_tool(self) -> bool:
        return self.tool_id is not None

    def triggers(self, ctx: ResolutionContext) -> bool:
        raise NotImplementedError

    def priority(self, ctx: ResolutionContext) -> int:
        """Lower runs first.  Override to honour a project's own choice."""
        return 0

    def wrapper_names(self) -> tuple:
        return self.windows_wrappers if os.name == "nt" else self.posix_wrappers

    def find_command(self, ctx: ResolutionContext) -> ToolCommand | None:
        """The executable to drive, wrapper first, or None if there is none."""
        wrapper = find_project_wrapper(ctx.project_dir, self.wrapper_names())
        if wrapper is not None:
            return ToolCommand([str(wrapper)], str(wrapper), "wrapper")
        return self.command_on_path()

    def command_on_path(self) -> ToolCommand | None:
        for executable in self.executables:
            found = shutil.which(executable)
            if found:
                return ToolCommand([found], found, "path")
        return None

    def describe(self, command: ToolCommand | None) -> str:
        if command is not None and command.source == "wrapper":
            return f"{self.label} Wrapper"
        return self.label

    def missing(self, ctx: ResolutionContext, fallback: str,
                kind: str = ToolErrorKind.TOOL_NOT_FOUND,
                found_version: str | None = None) -> MissingTool:
        return MissingTool(
            tool_id=self.tool_id,
            command=TOOLS[self.tool_id].command,
            resolver=self.id,
            project=str(ctx.profile.primary_target(ctx)),
            required_for=self.required_for,
            fallback=fallback,
            kind=kind,
            found_version=found_version,
            required_version=self.minimum_version,
            next_step=self.next_step,
        )

    def resolve(self, ctx: ResolutionContext,
                command: ToolCommand | None) -> Resolution:
        raise NotImplementedError


class LockfileResolver(Resolver):
    """A resolver that reads a lockfile the project already contains."""

    lockfiles: tuple = ()

    def triggers(self, ctx: ResolutionContext) -> bool:
        return ctx.has(*self.lockfiles)

    def find_command(self, ctx: ResolutionContext) -> ToolCommand | None:
        return None

    def lockfile(self, ctx: ResolutionContext) -> Path | None:
        for name in self.lockfiles:
            found = ctx.path(name)
            if found is not None:
                return found
        return None

    def describe(self, command: ToolCommand | None) -> str:
        return self.label


def failed(resolver: Resolver, kind: str, reason: str,
           command: ToolCommand | None = None, output: str = "") -> Resolution:
    return Resolution(
        resolver_id=resolver.id,
        resolver_label=resolver.describe(command),
        command=command,
        error=kind,
        reason=reason,
        output=output,
    )


def resolved(resolver: Resolver, dependencies: list,
             command: ToolCommand | None = None, output: str = "",
             diagnostics: list | None = None) -> Resolution:
    return Resolution(
        dependencies=dependencies,
        resolver_id=resolver.id,
        resolver_label=resolver.describe(command),
        command=command,
        output=output,
        diagnostics=diagnostics or [],
    )



# ---------------------------------------------------------------------------
# Maven
# ---------------------------------------------------------------------------

# Maven -- not the raw pom.xml -- decides which artifacts a project uses:
# parents, dependencyManagement, imported BOMs, ${properties} and conflict
# mediation all live inside Maven's model.

MAVEN_DEPENDENCY_PLUGIN = "org.apache.maven.plugins:maven-dependency-plugin"
# Pinned so the JSON output type is guaranteed to exist regardless of which
# plugin version the project itself would otherwise select.
MAVEN_DEPENDENCY_PLUGIN_VERSION = "3.8.1"

MAVEN_SCOPES = {"compile", "provided", "runtime", "test", "system", "import"}
# Scopes checkdeps treats as dev, matching what the static POM parser does.
MAVEN_DEV_SCOPES = {"test", "provided"}


def _parse_maven_id(raw) -> tuple | None:
    """
    Split a Maven coordinate string into its parts, or return None.

    Accepts ``g:a:version``, ``g:a:type:version``, ``g:a:type:version:scope``
    and ``g:a:type:classifier:version:scope`` -- the shapes plugin versions
    older than the expanded JSON schema emit as a bare ``id``.
    """
    if not isinstance(raw, str):
        return None
    parts = [part.strip() for part in raw.split(":")]
    if len(parts) < 3 or not all(parts[:3]):
        return None
    group, artifact = parts[0], parts[1]
    rest = parts[2:]

    scope = ""
    # A trailing scope only ever follows a type, so a three-part tail is the
    # shortest form that can carry one; that keeps a version named "test" safe.
    if len(rest) >= 3 and rest[-1].lower() in MAVEN_SCOPES:
        scope = rest.pop().lower()

    version = rest[-1]
    artifact_type = rest[0] if len(rest) >= 2 else ""
    classifier = rest[1] if len(rest) >= 3 else ""
    if not version:
        return None
    return group, artifact, version, artifact_type, classifier, scope


def _maven_coordinates(node) -> dict | None:
    """Read one dependency-tree node into plain coordinates, or None."""
    if not isinstance(node, dict):
        return None
    group = str(node.get("groupId") or "").strip()
    artifact = str(node.get("artifactId") or "").strip()
    version = str(node.get("version") or "").strip()
    scope = str(node.get("scope") or "").strip().lower()
    artifact_type = str(node.get("type") or "").strip()
    classifier = str(node.get("classifier") or "").strip()

    if not (group and artifact and version):
        parsed = _parse_maven_id(node.get("id"))
        if parsed is None:
            return None
        group, artifact, version = parsed[0], parsed[1], parsed[2]
        artifact_type = artifact_type or parsed[3]
        classifier = classifier or parsed[4]
        scope = scope or parsed[5]

    return {
        "groupId": group,
        "artifactId": artifact,
        "version": version,
        "scope": scope if scope in MAVEN_SCOPES else "compile",
        "type": artifact_type or "jar",
        "classifier": classifier or None,
    }


def _dependencies_from_tree(tree, source: str, into: dict,
                            resolver_id: str = "maven") -> None:
    """
    Walk one module's tree, adding its dependencies to ``into``.

    The root node is the module itself and is skipped; its children are the
    declared (direct) dependencies and everything below them is transitive.
    Maven reports an artifact once per path that reaches it, so the first
    record wins -- but reaching it directly later still promotes it.
    """
    if not isinstance(tree, dict):
        return

    def walk(node, direct: bool, parent: str | None) -> None:
        coords = _maven_coordinates(node)
        if coords is None:
            return
        name = "{groupId}:{artifactId}".format(**coords)
        key = (name, coords["version"], coords["classifier"])
        existing = into.get(key)
        if existing is not None:
            existing.direct = existing.direct or direct
            if source != existing.source_file and source not in existing.also_used_by:
                existing.also_used_by.append(source)
        else:
            into[key] = Dependency(
                name=name,
                version=coords["version"],
                ecosystem="Maven",
                source_file=source,
                is_dev=coords["scope"] in MAVEN_DEV_SCOPES,
                resolution="native",
                resolver=resolver_id,
                introduced_by=parent,
                scope=coords["scope"],
                direct=direct,
                artifact_type=coords["type"],
                classifier=coords["classifier"],
            )
        # Do not stop at an already-seen coordinate. Maven may omit a repeated
        # subtree on one path and include it on another; its children can
        # therefore still contain packages that have not been scanned.
        for child in node.get("children") or []:
            walk(child, False, name)

    for child in tree.get("children") or []:
        walk(child, True, None)


def _classify_maven_failure(output: str) -> tuple:
    """Map a failed Maven run onto (ToolErrorKind, one-line reason)."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    errors = [line for line in lines if line.startswith(("[ERROR]", "[FATAL]"))]

    def first_matching(*needles) -> str | None:
        for line in errors or lines:
            lowered = line.lower()
            if any(needle in lowered for needle in needles):
                return re.sub(r"^\[(ERROR|FATAL)\]\s*", "", line).strip(" -")
        return None

    resolution_hit = first_matching(
        "could not resolve dependencies",
        "could not resolve artifact",
        "could not find artifact",
        "failure to find",
        "non-resolvable parent pom",
        "non-resolvable import pom",
    )
    if resolution_hit:
        return ToolErrorKind.RESOLUTION_FAILED, resolution_hit

    plugin_hit = first_matching("plugin org.apache.maven.plugins", "no plugin found")
    if plugin_hit:
        return ToolErrorKind.TOOL_EXECUTION_FAILED, plugin_hit

    reason = ""
    for line in errors:
        reason = re.sub(r"^\[(ERROR|FATAL)\]\s*", "", line).strip()
        if reason:
            break
    return ToolErrorKind.TOOL_EXECUTION_FAILED, reason or "Maven exited with an error"


class MavenResolver(Resolver):
    """
    Ask Maven for the dependency graph of a pom.xml.

    Runs a single dependency-inspection goal -- never a lifecycle phase such as
    package, install, verify or test -- with the pom's own directory as the
    working directory, so the project's settings.xml, mirrors, credentials and
    local repository apply exactly as they would to a normal build.
    """

    id = "maven"
    label = "Maven"
    tool_id = "maven"
    executables = ("mvn",)
    windows_wrappers = ("mvnw.cmd", "mvnw.bat")
    posix_wrappers = ("mvnw",)
    supersedes = ("pom.xml",)
    required_for = "the resolved Maven dependency graph"

    def triggers(self, ctx: ResolutionContext) -> bool:
        return ctx.has("pom.xml")

    def command_line(self, pom: Path, output_file: Path,
                     command: ToolCommand) -> list:
        argv = [
            *command.argv,
            "-B",  # batch mode: no colour codes, no interactive prompts
            f"{MAVEN_DEPENDENCY_PLUGIN}:{MAVEN_DEPENDENCY_PLUGIN_VERSION}:tree",
            "-DoutputType=json",
            f"-DoutputFile={output_file}",
            # A reactor build writes one tree per module; without this they
            # overwrite each other and only the last module survives.
            "-DappendOutput=true",
        ]
        if pom.name != "pom.xml":
            argv += ["-f", str(pom)]
        return argv

    def resolve(self, ctx: ResolutionContext,
                command: ToolCommand | None) -> Resolution:
        pom = ctx.path("pom.xml")
        handle, temp_name = tempfile.mkstemp(prefix="checkdeps-maven-",
                                             suffix=".json")
        os.close(handle)
        output_file = Path(temp_name)
        try:
            argv = self.command_line(pom, output_file, command)
            process, error, reason = run_tool(argv, ctx.project_dir, ctx.timeout)
            if error is not None:
                return failed(self, error, reason, command)

            output = (process.stdout or "") + (process.stderr or "")
            if process.returncode != 0:
                kind, why = _classify_maven_failure(output)
                return failed(self, kind, why, command, output)

            try:
                raw = output_file.read_text(encoding="utf-8")
            except OSError as exc:
                return failed(self, ToolErrorKind.OUTPUT_INVALID,
                              f"Maven wrote no dependency tree ({exc})",
                              command, output)
            try:
                trees = json_objects(raw)
            except ValueError as exc:
                return failed(self, ToolErrorKind.OUTPUT_INVALID, str(exc),
                              command, output)

            collected: dict = {}
            for tree in trees:
                _dependencies_from_tree(tree, str(pom), collected, self.id)
            return resolved(self, list(collected.values()), command, output,
                            [f"resolution command: {' '.join(argv)}"])
        finally:
            # Both paths, always: nothing generated is left in the temp
            # directory, and nothing is ever written into the scanned project.
            try:
                output_file.unlink()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Gradle
# ---------------------------------------------------------------------------

# Gradle build scripts are programs, so checkdeps does not try to evaluate
# them: it asks Gradle for the graph it resolves and reads the report.

# Configurations worth scanning.  Anything ending in "Classpath" is what
# actually reaches the application or its tests; the legacy names cover older
# builds that never migrated.
GRADLE_LEGACY_CONFIGURATIONS = {"compile", "runtime", "default"}

GRADLE_COORDINATE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]*$")

# The configurations a static read of build.gradle understands, and whether
# each one only matters to tests.
GRADLE_STATIC_CONFIGURATIONS = {
    "implementation": False,
    "api": False,
    "compileOnly": False,
    "compileOnlyApi": False,
    "runtimeOnly": False,
    "developmentOnly": False,
    "annotationProcessor": False,
    "kapt": False,
    "ksp": False,
    "compile": False,
    "runtime": False,
    "testImplementation": True,
    "testCompileOnly": True,
    "testRuntimeOnly": True,
    "testAnnotationProcessor": True,
    "testCompile": True,
    "testRuntime": True,
    "androidTestImplementation": True,
}


def gradle_configuration_is_dev(name: str) -> bool:
    return name.lower().startswith(("test", "androidtest"))


def gradle_configuration_is_scanned(name: str) -> bool:
    return name.endswith("Classpath") or name in GRADLE_LEGACY_CONFIGURATIONS


def _gradle_tree_entry(line: str) -> tuple | None:
    """
    Split one line of a Gradle dependency report into (depth, entry).

    The report draws its tree in fixed five-character columns, so depth is
    counted rather than guessed from leading whitespace.
    """
    rest = line.rstrip()
    depth = 0
    while True:
        head = rest[:5]
        if head in ("|    ", "     "):
            rest = rest[5:]
            depth += 1
            continue
        if head in ("+--- ", "\\--- "):
            return depth + 1, rest[5:].strip()
        return None


def _gradle_selected_version(entry: str) -> tuple | None:
    """
    Read ``group:artifact:version`` out of one report entry.

    Handles the report's own notations: ``requested -> selected`` for conflict
    resolution, and the trailing markers for omitted subtrees.  Entries Gradle
    itself could not resolve are dropped rather than reported at their
    requested version.
    """
    text = entry.strip()
    unresolved = False
    while text.endswith((" (*)", " (n)", " (c)", " (+)")):
        unresolved = unresolved or text.endswith(" (n)")
        text = text[:-4].rstrip()
    if not text or text.startswith("project ") or text.startswith("--- "):
        return None
    if unresolved:
        return None

    requested, arrow, selected = text.partition(" -> ")
    parts = requested.split(":")
    if len(parts) < 2 or not parts[0] or not parts[1]:
        return None
    group, artifact = parts[0].strip(), parts[1].strip()
    version = selected.strip() if arrow else (parts[2].strip() if len(parts) > 2 else "")
    if not GRADLE_COORDINATE.match(version or ""):
        return None
    return group, artifact, version


def parse_gradle_report(text: str, source: str, resolver_id: str) -> list:
    """Turn a ``gradle dependencies`` report into normalised dependencies."""
    collected: dict = {}
    configuration = None
    stack: dict = {}
    for line in text.splitlines():
        entry = _gradle_tree_entry(line)
        if entry is None:
            stripped = line.strip()
            header = re.match(r"^([A-Za-z][A-Za-z0-9_]*)(?: - .*)?$", stripped)
            if header and not line.startswith(" "):
                configuration = header.group(1)
                stack = {}
            continue
        if configuration is None or not gradle_configuration_is_scanned(configuration):
            continue

        depth, body = entry
        coordinates = _gradle_selected_version(body)
        if coordinates is None:
            stack.pop(depth, None)
            continue
        group, artifact, version = coordinates
        name = f"{group}:{artifact}"
        stack[depth] = name
        for deeper in [key for key in stack if key > depth]:
            del stack[deeper]

        is_dev = gradle_configuration_is_dev(configuration)
        key = (name, version)
        existing = collected.get(key)
        if existing is not None:
            existing.direct = existing.direct or depth == 1
            existing.is_dev = existing.is_dev and is_dev
            continue
        collected[key] = Dependency(
            name=name,
            version=version,
            ecosystem="Maven",
            source_file=source,
            is_dev=is_dev,
            resolution="native",
            resolver=resolver_id,
            introduced_by=stack.get(depth - 1),
            scope=configuration,
            direct=depth == 1,
        )
    return list(collected.values())


class GradleResolver(Resolver):
    """
    Ask Gradle for its resolved dependency report.

    Only the read-only ``dependencies`` task is run: no build, no tests, no
    artifacts.  The wrapper is preferred because it pins the Gradle version
    the build was written for.
    """

    id = "gradle"
    label = "Gradle"
    tool_id = "gradle"
    executables = ("gradle",)
    windows_wrappers = ("gradlew.bat",)
    posix_wrappers = ("gradlew",)
    supersedes = ("build.gradle", "build.gradle.kts")
    required_for = "the resolved Gradle dependency graph"

    def triggers(self, ctx: ResolutionContext) -> bool:
        return ctx.has("build.gradle", "build.gradle.kts")

    def resolve(self, ctx: ResolutionContext,
                command: ToolCommand | None) -> Resolution:
        build_file = ctx.path("build.gradle") or ctx.path("build.gradle.kts")
        argv = [
            *command.argv,
            "--console=plain",
            "--quiet",
            # No daemon: a scan should not leave a background process behind
            # on a machine that was not already running Gradle builds.
            "--no-daemon",
        ]
        if ctx.options.offline:
            argv.append("--offline")
        argv.append("dependencies")
        process, error, reason = run_tool(argv, ctx.project_dir, ctx.timeout)
        if error is not None:
            return failed(self, error, reason, command)

        output = (process.stdout or "") + (process.stderr or "")
        if process.returncode != 0:
            return failed(self, ToolErrorKind.RESOLUTION_FAILED,
                          _first_error_line(output, "Gradle exited with an error"),
                          command, output)

        dependencies = parse_gradle_report(process.stdout or "", str(build_file),
                                           self.id)
        if not dependencies:
            # Gradle can report success while every classpath it printed
            # failed to resolve.  Nothing resolved is not an answer, so the
            # static reading of the build script gets its turn instead.
            reason = ("Gradle resolved no dependencies"
                      + (" (the report contains FAILED entries)"
                         if "FAILED" in output else ""))
            return failed(self, ToolErrorKind.RESOLUTION_FAILED, reason,
                          command, output)
        return resolved(self, dependencies, command, output,
                        [f"resolution command: {' '.join(argv)}"])


def _first_error_line(output: str, default: str) -> str:
    """The most useful single line out of a failed tool's output."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    for line in lines:
        lowered = line.lower()
        if lowered.startswith(("error:", "fatal:", "* what went wrong")):
            return line
    for index, line in enumerate(lines):
        if line.lower().startswith("* what went wrong") and index + 1 < len(lines):
            return lines[index + 1]
    for line in lines:
        if "error" in line.lower() or "could not" in line.lower():
            return line
    return lines[-1] if lines else default


def parse_build_gradle(path: Path) -> ParseReport:
    """
    Read declared dependencies out of a Gradle build script.

    A fallback only: build scripts are code, so anything computed at build
    time -- a version property, a platform BOM, a plugin-managed version --
    stays unresolved here.  Gradle itself is what resolves those.
    """
    try:
        text = path.read_text(encoding="utf-8-sig")
    except Exception as exc:
        return _read_error(path, exc)

    report = ParseReport()
    seen = set()

    def add(configuration: str, group: str, artifact: str, version, raw: str,
            lineno: int) -> None:
        if configuration not in GRADLE_STATIC_CONFIGURATIONS:
            return
        name = f"{group}:{artifact}"
        if (name, version) in seen:
            return
        seen.add((name, version))
        report.dependencies.append(Dependency(
            name=name,
            version=version,
            ecosystem="Maven",
            source_file=str(path),
            is_dev=GRADLE_STATIC_CONFIGURATIONS[configuration],
            specifier=version,
            resolution="manifest" if version else None,
            scope=configuration,
            line=lineno,
            raw=raw,
        ))

    string_notation = re.compile(
        r"""(?P<configuration>[A-Za-z][A-Za-z0-9]*)\s*[(\s]\s*
            (?P<quote>['"])(?P<coordinate>[^'"]+)(?P=quote)""",
        re.VERBOSE,
    )
    map_notation = re.compile(
        r"""(?P<configuration>[A-Za-z][A-Za-z0-9]*)\s*[(\s]\s*
            group:\s*['"](?P<group>[^'"]+)['"]\s*,\s*
            name:\s*['"](?P<artifact>[^'"]+)['"]
            (?:\s*,\s*version:\s*['"](?P<version>[^'"]+)['"])?""",
        re.VERBOSE,
    )

    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("//")[0]
        match = map_notation.search(line)
        if match:
            add(match.group("configuration"), match.group("group"),
                match.group("artifact"), match.group("version"), raw.strip(), lineno)
            continue
        match = string_notation.search(line)
        if not match:
            continue
        parts = match.group("coordinate").split(":")
        if len(parts) < 2 or "$" in parts[0] or "$" in parts[1]:
            continue          # an interpolated coordinate names no package
        version = parts[2].strip() if len(parts) > 2 else None
        if version and not GRADLE_COORDINATE.match(version):
            version = None
        add(match.group("configuration"), parts[0].strip(), parts[1].strip(),
            version or None, raw.strip(), lineno)
    return report



# ---------------------------------------------------------------------------
# JavaScript / TypeScript
# ---------------------------------------------------------------------------

# package.json records ranges; the lockfile records what those ranges resolved
# to, for the whole tree.  npm and Yarn lockfiles are deterministic formats
# that checkdeps reads directly, so no tool has to be installed.  pnpm's
# lockfile is pnpm's own business, so pnpm itself is asked.

NPM_DEPENDENCY_SECTIONS = [
    ("dependencies", False),
    ("devDependencies", True),
    ("optionalDependencies", False),
    ("peerDependencies", False),
]


def read_package_json(path: Path | None) -> dict:
    if path is None:
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def package_json_declarations(path: Path | None) -> tuple:
    """Return (direct names, dev-only names) as declared in package.json."""
    data = read_package_json(path)
    direct, dev_only = set(), set()
    for section, is_dev in NPM_DEPENDENCY_SECTIONS:
        names = data.get(section)
        if not isinstance(names, dict):
            continue
        for name in names:
            direct.add(name)
            if is_dev:
                dev_only.add(name)
    return direct, dev_only - (direct - dev_only)


def declared_package_manager(path: Path | None) -> str | None:
    """The ``packageManager`` field's tool name, e.g. "pnpm" -- or None."""
    field_value = read_package_json(path).get("packageManager")
    if not isinstance(field_value, str) or not field_value.strip():
        return None
    return field_value.strip().split("@")[0].lower() or None


def _npm_dependency(name: str, version: str, source: str, resolver_id: str,
                    *, direct: bool, is_dev: bool,
                    introduced_by: str | None = None) -> Dependency:
    return Dependency(
        name=name,
        version=version,
        ecosystem="npm",
        source_file=source,
        is_dev=is_dev,
        resolution="native",
        resolver=resolver_id,
        introduced_by=introduced_by,
        direct=direct,
    )


def _merge_dependency(into: dict, dependency: Dependency) -> None:
    key = (dependency.name, dependency.version)
    existing = into.get(key)
    if existing is None:
        into[key] = dependency
        return
    existing.direct = existing.direct or dependency.direct
    existing.is_dev = existing.is_dev and dependency.is_dev


def walk_npm_tree(node: dict, source: str, resolver_id: str, into: dict,
                  *, direct: bool = True, is_dev: bool = False,
                  parent: str | None = None, depth: int = 0) -> None:
    """
    Walk the nested ``{name: {version, dependencies: {...}}}`` shape.

    ``npm ls --json`` and ``pnpm ls --json`` both produce it, so one walker
    serves both.  Entries npm marks missing or unmet have no version and are
    skipped rather than reported at a guessed one.
    """
    if not isinstance(node, dict) or depth > 64:
        return
    for name, entry in node.items():
        if not isinstance(entry, dict):
            continue
        version = entry.get("version")
        if not isinstance(version, str) or not version:
            continue
        dev = bool(entry.get("dev")) or is_dev
        _merge_dependency(into, _npm_dependency(
            name, version, source, resolver_id,
            direct=direct, is_dev=dev, introduced_by=parent,
        ))
        walk_npm_tree(entry.get("dependencies") or {}, source, resolver_id, into,
                      direct=False, is_dev=dev, parent=name, depth=depth + 1)


class NpmLockResolver(LockfileResolver):
    """Read package-lock.json / npm-shrinkwrap.json, every version pinned."""

    id = "npm-lock"
    label = "package-lock.json"
    lockfiles = ("package-lock.json", "npm-shrinkwrap.json")
    supersedes = ("package.json",)

    def priority(self, ctx: ResolutionContext) -> int:
        return -1 if declared_package_manager(ctx.path("package.json")) == "npm" else 0

    def resolve(self, ctx: ResolutionContext,
                command: ToolCommand | None) -> Resolution:
        lock = self.lockfile(ctx)
        try:
            data = json.loads(lock.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          f"could not read {lock.name}: {exc}")
        if not isinstance(data, dict):
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          f"{lock.name} is not a lockfile object")

        direct_names, dev_names = package_json_declarations(ctx.path("package.json"))
        source = str(lock)
        collected: dict = {}

        packages = data.get("packages")
        if isinstance(packages, dict) and packages:
            # Lockfile v2/v3: one flat entry per installed path.
            root = packages.get("") or {}
            if isinstance(root, dict):
                for section, _ in NPM_DEPENDENCY_SECTIONS:
                    names = root.get(section)
                    if isinstance(names, dict):
                        direct_names.update(names)
            for location, entry in packages.items():
                if not location or not isinstance(entry, dict):
                    continue
                if entry.get("link") or "node_modules/" not in location:
                    continue          # workspace symlinks are not packages
                version = entry.get("version")
                if not isinstance(version, str) or not version:
                    continue
                installed_name = location.rsplit("node_modules/", 1)[1]
                # npm aliases keep the alias in the installation path but
                # record the registry package's real name in the entry. OSV
                # indexes that real name, not the local alias.
                recorded_name = entry.get("name")
                name = (recorded_name.strip()
                        if isinstance(recorded_name, str) and recorded_name.strip()
                        else installed_name)
                _merge_dependency(collected, _npm_dependency(
                    name, version, source, self.id,
                    direct=installed_name in direct_names or name in direct_names,
                    is_dev=bool(entry.get("dev") or entry.get("devOptional"))
                    or installed_name in dev_names or name in dev_names,
                ))
        else:
            # Lockfile v1: a nested tree under "dependencies".
            walk_npm_tree(data.get("dependencies") or {}, source, self.id,
                          collected)
            for dependency in collected.values():
                dependency.direct = dependency.name in direct_names
                dependency.is_dev = dependency.is_dev or dependency.name in dev_names

        if not collected:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          f"{lock.name} listed no resolved packages")
        return resolved(self, list(collected.values()))


# Yarn's classic and Berry lockfiles are different formats that happen to look
# alike; the entry key says which protocol an entry uses, and only npm-hosted
# packages have versions OSV can be asked about.
YARN_DESCRIPTOR = re.compile(r"^(?P<name>@?[^@\s]+(?:/[^@\s]+)?)@(?P<range>.*)$")
YARN_NPM_PROTOCOLS = ("npm:", "")
YARN_SKIPPED_PROTOCOLS = ("workspace:", "patch:", "link:", "portal:", "file:",
                          "exec:", "git:", "github:", "http:", "https:")


def parse_yarn_lock(text: str) -> list:
    """
    Read (name, version) pairs out of either Yarn lockfile generation.

    Classic writes ``version "1.2.3"``, Berry writes ``version: 1.2.3``; both
    key their entries on comma-separated descriptors.  Berry's ``__metadata``
    block carries a version field of its own and is skipped explicitly.
    """
    entries = []
    descriptors: list = []
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        if not line.startswith((" ", "\t")):
            if not line.endswith(":"):
                descriptors = []
                continue
            descriptors = [
                part.strip().strip('"').strip("'")
                for part in line[:-1].split(",")
            ]
            continue
        if not descriptors:
            continue
        stripped = line.strip()
        match = re.match(r'^version:?\s+"?([^"\s]+)"?$', stripped)
        if not match:
            continue
        version = match.group(1)
        for descriptor in descriptors:
            if descriptor == "__metadata":
                continue
            parsed = YARN_DESCRIPTOR.match(descriptor)
            if parsed is None:
                continue
            protocol = parsed.group("range")
            if protocol.startswith(YARN_SKIPPED_PROTOCOLS):
                continue
            name = parsed.group("name")
            if name:
                entries.append((name, version))
        descriptors = []
    return entries


class YarnLockResolver(LockfileResolver):
    """Read yarn.lock, classic or Berry."""

    id = "yarn-lock"
    label = "yarn.lock"
    lockfiles = ("yarn.lock",)
    supersedes = ("package.json",)

    def priority(self, ctx: ResolutionContext) -> int:
        return -1 if declared_package_manager(ctx.path("package.json")) == "yarn" else 0

    def resolve(self, ctx: ResolutionContext,
                command: ToolCommand | None) -> Resolution:
        lock = self.lockfile(ctx)
        try:
            text = lock.read_text(encoding="utf-8-sig")
        except OSError as exc:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          f"could not read {lock.name}: {exc}")

        direct_names, dev_names = package_json_declarations(ctx.path("package.json"))
        source = str(lock)
        collected: dict = {}
        for name, version in parse_yarn_lock(text):
            _merge_dependency(collected, _npm_dependency(
                name, version, source, self.id,
                direct=name in direct_names,
                is_dev=name in dev_names,
            ))
        if not collected:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          "yarn.lock listed no resolved packages")
        return resolved(self, list(collected.values()))


class PnpmResolver(Resolver):
    """
    Ask pnpm for the tree it installed.

    pnpm-lock.yaml is pnpm's own format and changes between majors, so pnpm is
    asked instead of parsed.  ``pnpm ls`` only reads what is on disk -- it
    installs nothing.
    """

    id = "pnpm"
    label = "pnpm"
    tool_id = "pnpm"
    executables = ("pnpm",)
    minimum_version = "7"
    supersedes = ("package.json",)
    required_for = "the resolved pnpm dependency graph"
    next_step = "pnpm install"

    def triggers(self, ctx: ResolutionContext) -> bool:
        return (ctx.has("pnpm-lock.yaml")
                or declared_package_manager(ctx.path("package.json")) == "pnpm")

    def priority(self, ctx: ResolutionContext) -> int:
        return -1 if declared_package_manager(ctx.path("package.json")) == "pnpm" else 0

    def resolve(self, ctx: ResolutionContext,
                command: ToolCommand | None) -> Resolution:
        argv = [*command.argv, "ls", "--depth", "Infinity", "--json"]
        process, error, reason = run_tool(argv, ctx.project_dir, ctx.timeout)
        if error is not None:
            return failed(self, error, reason, command)
        output = (process.stdout or "") + (process.stderr or "")
        if process.returncode != 0:
            return failed(self, ToolErrorKind.RESOLUTION_FAILED,
                          _first_error_line(output, "pnpm exited with an error"),
                          command, output)
        try:
            projects = json.loads(process.stdout or "[]")
        except ValueError as exc:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          f"pnpm did not return JSON ({exc})", command, output)

        source = str(ctx.path("package.json") or ctx.path("pnpm-lock.yaml"))
        collected: dict = {}
        for project in projects if isinstance(projects, list) else [projects]:
            if not isinstance(project, dict):
                continue
            for section, is_dev in NPM_DEPENDENCY_SECTIONS:
                walk_npm_tree(project.get(section) or {}, source, self.id,
                              collected, is_dev=is_dev)
        if not collected:
            return failed(
                self, ToolErrorKind.RESOLUTION_FAILED,
                "pnpm reported no installed packages -- run 'pnpm install' first",
                command, output,
            )
        return resolved(self, list(collected.values()), command, output,
                        [f"resolution command: {' '.join(argv)}"])


class NpmTreeResolver(Resolver):
    """
    Ask npm for the tree it installed.

    Only useful once ``npm install`` has run, so it sits behind the lockfile
    resolvers, which need nothing on disk but the lockfile itself.
    """

    id = "npm"
    label = "npm"
    tool_id = "npm"
    executables = ("npm",)
    supersedes = ("package.json",)
    required_for = "the installed npm dependency tree"
    next_step = "npm install"

    def triggers(self, ctx: ResolutionContext) -> bool:
        return (ctx.project_dir / "node_modules").is_dir()

    def resolve(self, ctx: ResolutionContext,
                command: ToolCommand | None) -> Resolution:
        argv = [*command.argv, "ls", "--all", "--json"]
        process, error, reason = run_tool(argv, ctx.project_dir, ctx.timeout)
        if error is not None:
            return failed(self, error, reason, command)
        output = (process.stdout or "") + (process.stderr or "")
        try:
            # npm exits non-zero for peer/extraneous complaints while still
            # printing a complete tree, so the JSON is read before judging.
            data = json.loads(process.stdout or "")
        except ValueError:
            return failed(self, ToolErrorKind.RESOLUTION_FAILED,
                          _first_error_line(output, "npm exited with an error"),
                          command, output)

        source = str(ctx.path("package.json"))
        collected: dict = {}
        walk_npm_tree(data.get("dependencies") or {}, source, self.id, collected)
        if not collected:
            return failed(self, ToolErrorKind.RESOLUTION_FAILED,
                          "npm reported no installed packages", command, output)
        return resolved(self, list(collected.values()), command, output,
                        [f"resolution command: {' '.join(argv)}"])



# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

# Python's resolvers write their answer down: uv.lock, poetry.lock and
# Pipfile.lock each pin the exact version of every package in the graph,
# transitive ones included.  Reading them beats running anything -- it needs
# no tool installed, touches no environment, and installs nothing, which is
# the one thing a scanner must never do to the project it is scanning.


def _load_toml(path: Path):
    import tomllib
    return tomllib.loads(path.read_text(encoding="utf-8-sig"))


def _python_dependency(name: str, version: str, source: str, resolver_id: str,
                       *, direct: bool, is_dev: bool) -> Dependency:
    return Dependency(
        name=canonicalize_name(name),
        version=version,
        ecosystem="PyPI",
        source_file=source,
        is_dev=is_dev,
        resolution="lockfile",
        resolver=resolver_id,
        direct=direct,
    )


def _names_from(value) -> set:
    """Collect package names from the several shapes lock tables use."""
    names = set()
    if isinstance(value, list):
        for item in value:
            if isinstance(item, str):
                names.add(canonicalize_name(item))
            elif isinstance(item, dict) and isinstance(item.get("name"), str):
                names.add(canonicalize_name(item["name"]))
    elif isinstance(value, dict):
        for key, nested in value.items():
            if key in ("dependencies", "extras"):
                names |= _names_from(nested)
            elif isinstance(nested, (list, dict)):
                names |= _names_from(nested)
            elif isinstance(key, str):
                names.add(canonicalize_name(key))
    return names


class UvLockResolver(LockfileResolver):
    """Read uv.lock: every package uv selected, with its exact version."""

    id = "uv-lock"
    label = "uv.lock"
    lockfiles = ("uv.lock",)
    supersedes = ("pyproject.toml",)

    def resolve(self, ctx: ResolutionContext,
                command: ToolCommand | None) -> Resolution:
        lock = self.lockfile(ctx)
        try:
            data = _load_toml(lock)
        except Exception as exc:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          f"could not read uv.lock: {exc}")

        packages = data.get("package")
        if not isinstance(packages, list) or not packages:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          "uv.lock listed no packages")

        direct, dev = set(), set()
        roots = set()
        for package in packages:
            if not isinstance(package, dict):
                continue
            source = package.get("source")
            # The project itself is locked as a package with a local source.
            if isinstance(source, dict) and ({"virtual", "editable"} & set(source)):
                roots.add(canonicalize_name(str(package.get("name") or "")))
                direct |= _names_from(package.get("dependencies"))
                direct |= _names_from(package.get("optional-dependencies"))
                dev |= _names_from(package.get("dev-dependencies"))

        collected = []
        for package in packages:
            if not isinstance(package, dict):
                continue
            name = str(package.get("name") or "")
            version = str(package.get("version") or "")
            if not name or not version:
                continue
            canonical = canonicalize_name(name)
            if canonical in roots:
                continue
            collected.append(_python_dependency(
                name, version, str(lock), self.id,
                direct=canonical in direct or canonical in dev,
                is_dev=canonical in dev and canonical not in direct,
            ))
        if not collected:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          "uv.lock contained no resolved packages")
        return resolved(self, collected)


def poetry_declarations(pyproject: Path | None) -> tuple:
    """Direct and dev-only package names declared for Poetry."""
    if pyproject is None:
        return set(), set()
    try:
        data = _load_toml(pyproject)
    except Exception:
        return set(), set()
    poetry = ((data.get("tool") or {}).get("poetry") or {})
    direct = {
        canonicalize_name(name)
        for name in (poetry.get("dependencies") or {})
        if name.lower() != "python"
    }
    dev = _names_from(poetry.get("dev-dependencies") or {})
    for group in (poetry.get("group") or {}).values():
        if isinstance(group, dict):
            dev |= {
                canonicalize_name(name)
                for name in (group.get("dependencies") or {})
                if name.lower() != "python"
            }
    return direct, dev - direct


class PoetryLockResolver(LockfileResolver):
    """Read poetry.lock: the graph Poetry resolved, pinned."""

    id = "poetry-lock"
    label = "poetry.lock"
    lockfiles = ("poetry.lock",)
    supersedes = ("pyproject.toml",)

    def resolve(self, ctx: ResolutionContext,
                command: ToolCommand | None) -> Resolution:
        lock = self.lockfile(ctx)
        try:
            data = _load_toml(lock)
        except Exception as exc:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          f"could not read poetry.lock: {exc}")
        packages = data.get("package")
        if not isinstance(packages, list) or not packages:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          "poetry.lock listed no packages")

        direct, dev = poetry_declarations(ctx.path("pyproject.toml"))
        collected = []
        for package in packages:
            if not isinstance(package, dict):
                continue
            name = str(package.get("name") or "")
            version = str(package.get("version") or "")
            if not name or not version:
                continue
            canonical = canonicalize_name(name)
            # Poetry <1.5 recorded the group on the package itself.
            category = str(package.get("category") or "").lower()
            collected.append(_python_dependency(
                name, version, str(lock), self.id,
                direct=canonical in direct or canonical in dev,
                is_dev=canonical in dev or category == "dev",
            ))
        if not collected:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          "poetry.lock contained no resolved packages")
        return resolved(self, collected)


class PipenvLockResolver(LockfileResolver):
    """Read Pipfile.lock, marker evaluation and all."""

    id = "pipenv-lock"
    label = "Pipfile.lock"
    lockfiles = ("Pipfile.lock",)
    supersedes = ("Pipfile", "Pipfile.lock")

    def resolve(self, ctx: ResolutionContext,
                command: ToolCommand | None) -> Resolution:
        lock = self.lockfile(ctx)
        report = parse_pipfile_lock(lock, **ctx.options.python_parser_kwargs())
        if report.errors:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          report.errors[0].message)
        direct = set()
        pipfile = ctx.path("Pipfile")
        if pipfile is not None:
            try:
                data = _load_toml(pipfile)
                direct = _names_from(data.get("packages") or {}) | _names_from(
                    data.get("dev-packages") or {})
            except Exception:
                direct = set()
        for dependency in report.dependencies:
            dependency.resolver = self.id
            dependency.direct = not direct or dependency.name in direct
        outcome = resolved(self, report.dependencies)
        outcome.diagnostics = [f"{len(report.inactive)} skipped by marker"]
        return outcome


class PythonLockAdvice:
    """
    Which Python manager a project uses, and whether its lock is present.

    Used to explain, when nothing could be resolved, exactly which tool would
    close the gap -- and to offer installation help when that tool is missing
    too.
    """

    MANAGERS = [
        ("uv", "uv.lock", "uv lock"),
        ("poetry", "poetry.lock", "poetry lock"),
        ("pipenv", "Pipfile.lock", "pipenv lock"),
    ]

    @staticmethod
    def declared(ctx: "ResolutionContext") -> list:
        declared = []
        pyproject = ctx.path("pyproject.toml")
        tables = {}
        if pyproject is not None:
            try:
                tables = _load_toml(pyproject)
            except Exception:
                tables = {}
        tool_tables = tables.get("tool") or {}
        backend = str(((tables.get("build-system") or {}).get("build-backend")
                       or "")).lower()

        if "uv" in tool_tables or ctx.has("uv.lock"):
            declared.append("uv")
        if "poetry" in tool_tables or "poetry" in backend or ctx.has("poetry.lock"):
            declared.append("poetry")
        if ctx.has("Pipfile", "Pipfile.lock"):
            declared.append("pipenv")
        return declared


# ---------------------------------------------------------------------------
# Rust
# ---------------------------------------------------------------------------


class CargoLockResolver(LockfileResolver):
    """Read Cargo.lock: the exact crate graph Cargo resolved."""

    id = "cargo-lock"
    label = "Cargo.lock"
    lockfiles = ("Cargo.lock",)
    supersedes = ("Cargo.toml",)

    def resolve(self, ctx: ResolutionContext,
                command: ToolCommand | None) -> Resolution:
        lock = self.lockfile(ctx)
        try:
            data = _load_toml(lock)
        except Exception as exc:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          f"could not read Cargo.lock: {exc}")
        packages = data.get("package")
        if not isinstance(packages, list) or not packages:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          "Cargo.lock listed no packages")

        manifest = ctx.path("Cargo.toml")
        root_name, direct, dev = "", set(), set()
        if manifest is not None:
            try:
                toml = _load_toml(manifest)
                root_name = str((toml.get("package") or {}).get("name") or "")
                direct = set(toml.get("dependencies") or {}) | set(
                    toml.get("build-dependencies") or {})
                dev = set(toml.get("dev-dependencies") or {})
            except Exception:
                pass

        collected = []
        for package in packages:
            if not isinstance(package, dict):
                continue
            name = str(package.get("name") or "")
            version = str(package.get("version") or "")
            if not name or not version or name == root_name:
                continue
            collected.append(Dependency(
                name=name,
                version=version,
                ecosystem="crates.io",
                source_file=str(lock),
                is_dev=name in dev and name not in direct,
                resolution="lockfile",
                resolver=self.id,
                direct=name in direct or name in dev,
            ))
        if not collected:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          "Cargo.lock contained no resolved crates")
        return resolved(self, collected)


class CargoMetadataResolver(Resolver):
    """Ask Cargo for the resolved crate graph when there is no Cargo.lock."""

    id = "cargo"
    label = "cargo metadata"
    tool_id = "cargo"
    executables = ("cargo",)
    supersedes = ("Cargo.toml",)
    required_for = "the resolved Rust crate graph"

    def triggers(self, ctx: ResolutionContext) -> bool:
        return ctx.has("Cargo.toml")

    def resolve(self, ctx: ResolutionContext,
                command: ToolCommand | None) -> Resolution:
        argv = [*command.argv, "metadata", "--format-version", "1"]
        if ctx.options.offline:
            argv.append("--offline")
        process, error, reason = run_tool(argv, ctx.project_dir, ctx.timeout)
        if error is not None:
            return failed(self, error, reason, command)
        output = (process.stdout or "") + (process.stderr or "")
        if process.returncode != 0:
            return failed(self, ToolErrorKind.RESOLUTION_FAILED,
                          _first_error_line(output, "cargo exited with an error"),
                          command, output)
        try:
            data = json.loads(process.stdout or "")
        except ValueError as exc:
            return failed(self, ToolErrorKind.OUTPUT_INVALID,
                          f"cargo did not return JSON ({exc})", command, output)

        workspace = set(data.get("workspace_members") or [])
        resolve_graph = data.get("resolve") or {}
        root = resolve_graph.get("root")
        direct = set()
        for node in resolve_graph.get("nodes") or []:
            if isinstance(node, dict) and node.get("id") == root:
                for dep in node.get("deps") or []:
                    if isinstance(dep, dict) and isinstance(dep.get("name"), str):
                        direct.add(dep["name"].replace("_", "-"))

        source = str(ctx.path("Cargo.toml"))
        collected = []
        for package in data.get("packages") or []:
            if not isinstance(package, dict):
                continue
            name = str(package.get("name") or "")
            version = str(package.get("version") or "")
            if not name or not version or package.get("id") in workspace:
                continue
            collected.append(Dependency(
                name=name, version=version, ecosystem="crates.io",
                source_file=source, resolution="native", resolver=self.id,
                direct=name.replace("_", "-") in direct,
            ))
        if not collected:
            return failed(self, ToolErrorKind.RESOLUTION_FAILED,
                          "cargo reported no packages", command, output)
        return resolved(self, collected, command, output,
                        [f"resolution command: {' '.join(argv)}"])


# ---------------------------------------------------------------------------
# Go
# ---------------------------------------------------------------------------


class GoListResolver(Resolver):
    """
    Ask the Go toolchain which module versions it selects.

    go.mod records requirements; minimal version selection and any ``replace``
    directive decide what is actually built, and only Go knows the outcome.
    """

    id = "go"
    label = "go list"
    tool_id = "go"
    executables = ("go",)
    supersedes = ("go.mod",)
    required_for = "the module versions Go selects"

    def triggers(self, ctx: ResolutionContext) -> bool:
        return ctx.has("go.mod")

    def resolve(self, ctx: ResolutionContext,
                command: ToolCommand | None) -> Resolution:
        argv = [*command.argv, "list", "-m", "-json", "all"]
        # Go has no offline flag: refusing the proxy is what confines it to
        # the module cache already on disk.
        environment = {"GOPROXY": "off"} if ctx.options.offline else None
        process, error, reason = run_tool(argv, ctx.project_dir, ctx.timeout,
                                          environment)
        if error is not None:
            return failed(self, error, reason, command)
        output = (process.stdout or "") + (process.stderr or "")
        if process.returncode != 0:
            return failed(self, ToolErrorKind.RESOLUTION_FAILED,
                          _first_error_line(output, "go exited with an error"),
                          command, output)
        try:
            modules = json_objects(process.stdout or "")
        except ValueError as exc:
            return failed(self, ToolErrorKind.OUTPUT_INVALID, str(exc),
                          command, output)

        source = str(ctx.path("go.mod"))
        collected = []
        for module in modules:
            if not isinstance(module, dict) or module.get("Main"):
                continue
            direct = not module.get("Indirect")
            replacement = module.get("Replace")
            if isinstance(replacement, dict):
                module = replacement
            path = str(module.get("Path") or "")
            version = str(module.get("Version") or "")
            if not path or not version:
                continue          # a filesystem replacement has no version
            collected.append(Dependency(
                name=path,
                version=version.removeprefix("v"),
                ecosystem="Go",
                source_file=source,
                resolution="native",
                resolver=self.id,
                direct=direct,
            ))
        if not collected:
            return failed(self, ToolErrorKind.RESOLUTION_FAILED,
                          "go listed no modules", command, output)
        return resolved(self, collected, command, output,
                        [f"resolution command: {' '.join(argv)}"])


# ---------------------------------------------------------------------------
# Ecosystem registry and discovery
# ---------------------------------------------------------------------------


@dataclass
class ScanOptions:
    """Everything the parsers and resolvers need to know about the scan."""

    environment: dict = field(default_factory=dict)   # PEP 508 marker overrides
    resolver: VersionResolver | None = None
    skip_dev: bool = False
    verbose: bool = False
    no_native: bool = False          # never run project tooling; parse only
    offline: bool = False            # ask resolvers not to reach the network
    require_native: bool = False     # a missing resolver tool fails the scan
    resolver_timeout: int = DEFAULT_RESOLVER_TIMEOUT
    rerun_hint: str = "checkdeps ."  # shown in installation help

    def python_parser_kwargs(self) -> dict:
        return {
            "environment": self.environment,
            "resolver": self.resolver or VersionResolver(),
        }


@dataclass
class ScanRecord:
    """What happened to one manifest, ready for any presentation layer."""

    ecosystem: str
    target: str
    resolver: str
    native: bool = False
    total: int = 0
    direct: int = 0
    transitive: int = 0
    indeterminate: int = 0
    warnings: list = field(default_factory=list)
    missing_tool: MissingTool | None = None
    diagnostics: list = field(default_factory=list)


@dataclass
class ResolverProfile:
    """
    Everything checkdeps knows about one ecosystem.

    Adding an ecosystem means adding a profile -- discovery, resolution,
    fallback and the OSV mapping all read from here, and the scanning layer
    below never learns a new name.
    """

    ecosystem: str                  # label shown to the user
    osv_ecosystem: str              # the name OSV knows it by
    manifests: tuple                # declaration files, in preference order
    lockfiles: tuple                # resolved-state files
    resolvers: tuple                # ordered candidates, most authoritative first
    static_parsers: dict            # filename -> parser, the always-available path
    advisor: object = None          # optional hook adding guidance to a record

    @property
    def detection(self) -> tuple:
        return tuple(self.manifests) + tuple(self.lockfiles)

    @property
    def static_parser(self):
        """The parser for this profile's primary manifest."""
        return self.static_parsers.get(self.manifests[0]) if self.manifests else None

    def files_in(self, project_dir: Path) -> dict:
        found = {}
        for name in self.detection:
            candidate = project_dir / name
            if candidate.exists():
                found[name] = candidate
        return found

    def primary_target(self, ctx: "ResolutionContext") -> Path:
        for name in self.detection:
            if name in ctx.files:
                return ctx.files[name]
        return ctx.project_dir

    def fallback_description(self, ctx: "ResolutionContext") -> str:
        names = [name for name in self.manifests if name in ctx.files]
        if not names:
            return "no static analysis is possible for this project"
        return "static {} analysis".format(" and ".join(names))

    def candidates(self, ctx: "ResolutionContext") -> list:
        applicable = [r for r in self.resolvers if r.triggers(ctx)]
        # A project that names its package manager gets that one first.
        return sorted(applicable, key=lambda resolver: resolver.priority(ctx))

    def resolve(self, ctx: "ResolutionContext", record: ScanRecord):
        """Try each candidate resolver in turn; None when none could run."""
        fallback = self.fallback_description(ctx)
        for resolver in self.candidates(ctx):
            command = None
            if resolver.needs_tool:
                command = resolver.find_command(ctx)
                if command is None:
                    tool = TOOLS[resolver.tool_id]
                    record.warnings.append(f"{tool.command} not found")
                    if record.missing_tool is None:
                        record.missing_tool = resolver.missing(ctx, fallback)
                    continue
                if resolver.minimum_version or ctx.options.verbose:
                    command.version = tool_version(command, resolver.version_argument)
                if resolver.minimum_version:
                    if version_at_least(command.version,
                                        resolver.minimum_version) is False:
                        tool = TOOLS[resolver.tool_id]
                        record.warnings.append(
                            f"{tool.display_name} {command.version} is older than "
                            f"the {resolver.minimum_version} this resolver needs"
                        )
                        if record.missing_tool is None:
                            record.missing_tool = resolver.missing(
                                ctx, fallback, ToolErrorKind.TOOL_VERSION_TOO_OLD,
                                command.version,
                            )
                        continue
                record.diagnostics.append(
                    f"{resolver.describe(command)}: {command.display}"
                    + (f" ({command.version})" if command.version else "")
                )

            outcome = resolver.resolve(ctx, command)
            record.diagnostics.extend(outcome.diagnostics)
            if outcome.ok:
                return outcome
            record.warnings.append(
                f"{resolver.describe(command)} could not resolve "
                f"({outcome.error}): {outcome.reason}"
            )
            if outcome.output and ctx.options.verbose:
                record.diagnostics.extend(_log_tail(outcome.output))
        return None

    def scan(self, ctx: "ResolutionContext") -> tuple:
        """Resolve or parse one project, returning (report, records)."""
        report = ParseReport()
        records: list = []
        outcome = None
        pending = ScanRecord(self.ecosystem, str(self.primary_target(ctx)), "")

        if self.resolvers and not ctx.options.no_native:
            outcome = self.resolve(ctx, pending)

        superseded: set = set()
        if outcome is not None:
            winner = next((resolver for resolver in self.resolvers
                           if resolver.id == outcome.resolver_id), None)
            superseded = set(winner.supersedes) if winner is not None else set()
            report.dependencies.extend(outcome.dependencies)
            pending.resolver = outcome.resolver_label
            pending.native = True
            _fill_counts(pending, outcome.dependencies)
            records.append(pending)
            pending = None

        for name in self.manifests:
            path = ctx.files.get(name)
            if path is None or name in superseded:
                continue
            parser = self.static_parsers.get(name)
            if parser is None:
                continue
            sub = _run_parser(parser, path, ctx.options)
            record = pending or ScanRecord(self.ecosystem, str(path), "")
            record.target = str(path)
            record.resolver = f"static {name} analysis"
            record.native = False
            _fill_counts(record, sub.dependencies)
            report.merge(sub)
            records.append(record)
            pending = None

        # The registry owns the OSV mapping, so nothing downstream has to
        # learn a new ecosystem name -- and no resolver can drift from it.
        for dependency in report.dependencies:
            dependency.ecosystem = self.osv_ecosystem
        for dependency in report.inactive:
            dependency.ecosystem = self.osv_ecosystem

        if self.advisor is not None:
            self.advisor(ctx, records[0] if records else pending)

        if pending is not None:          # nothing to parse, but something to say
            pending.resolver = "no analysis available"
            records.append(pending)

        if ctx.options.require_native and self.candidates(ctx) and outcome is None:
            target = str(self.primary_target(ctx))
            report.issues.append(ParseIssue(
                "native_resolution_required", "error",
                f"{self.ecosystem}: native resolution was required but no "
                "resolver could run", target,
            ))
        return report, records


def _fill_counts(record: ScanRecord, dependencies: list) -> None:
    record.total = len(dependencies)
    record.direct = sum(1 for dep in dependencies if dep.direct)
    record.transitive = record.total - record.direct
    record.indeterminate = sum(1 for dep in dependencies if not dep.resolved)


def _log_tail(output: str, limit: int = 40) -> list:
    """The tail of a tool's log -- only ever shown with --verbose."""
    lines = [redact_secrets(line.rstrip())
             for line in output.splitlines() if line.strip()]
    trimmed = lines[-limit:]
    notes = []
    if len(lines) > len(trimmed):
        notes.append(f"... {len(lines) - len(trimmed)} earlier lines")
    notes.extend(trimmed)
    return notes


def python_lock_advisor(ctx: "ResolutionContext", record: ScanRecord) -> None:
    """
    Explain the one thing that would let checkdeps resolve this project.

    Ranges in a pyproject.toml name no version.  The project's own manager can
    write down which versions it picks -- so say which manager, whether it is
    installed, and what to run.  checkdeps never runs it: locking a project is
    the developer's decision, not a scanner's.
    """
    if record is None or record.native:
        return
    for manager in PythonLockAdvice.declared(ctx):
        lockfile, command = {
            "uv": ("uv.lock", "uv lock"),
            "poetry": ("poetry.lock", "poetry lock"),
            "pipenv": ("Pipfile.lock", "pipenv lock"),
        }[manager]
        if ctx.has(lockfile):
            continue                      # present but unreadable: already warned
        tool = TOOLS[manager]
        if shutil.which(tool.command) is None:
            record.warnings.append(
                f"{tool.display_name} is not installed and there is no {lockfile}"
            )
            if record.missing_tool is None:
                record.missing_tool = MissingTool(
                    tool_id=manager,
                    command=tool.command,
                    resolver=f"{manager}-lock",
                    project=str(ctx.profile.primary_target(ctx)),
                    required_for="exact versions for this Python project",
                    fallback=ctx.profile.fallback_description(ctx),
                    next_step=command,
                )
        else:
            record.warnings.append(
                f"no {lockfile} -- run '{command}' so checkdeps can read exact "
                "versions"
            )
        return


MAVEN_NOT_USED = ("Maven was not used: 'mvn dependency:tree' did not produce "
                  "this project's dependency graph, so transitive dependencies "
                  "are missing and versions come from the raw pom.xml")


def maven_advisor(ctx: "ResolutionContext", record: ScanRecord) -> None:
    """
    Say so whenever a Java project was read without Maven.

    Only ``mvn dependency:tree`` sees the real graph -- parents, BOMs,
    properties and mediation -- so a static read must never pass silently.
    """
    if record is None or record.native:
        return
    reason = " (--no-native)" if ctx.options.no_native else ""
    record.warnings.append(MAVEN_NOT_USED + reason)


PROFILES = [
    ResolverProfile(
        ecosystem="Maven",
        osv_ecosystem="Maven",
        manifests=("pom.xml",),
        lockfiles=(),
        resolvers=(MavenResolver(),),
        static_parsers={"pom.xml": parse_pom_xml},
        advisor=maven_advisor,
    ),
    ResolverProfile(
        ecosystem="Gradle",
        osv_ecosystem="Maven",
        manifests=("build.gradle", "build.gradle.kts"),
        lockfiles=(),
        resolvers=(GradleResolver(),),
        static_parsers={
            "build.gradle": parse_build_gradle,
            "build.gradle.kts": parse_build_gradle,
        },
    ),
    ResolverProfile(
        ecosystem="npm",
        osv_ecosystem="npm",
        manifests=("package.json",),
        lockfiles=("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml",
                   "yarn.lock"),
        resolvers=(PnpmResolver(), NpmLockResolver(), YarnLockResolver(),
                   NpmTreeResolver()),
        static_parsers={"package.json": parse_package_json},
    ),
    ResolverProfile(
        ecosystem="Python",
        osv_ecosystem="PyPI",
        manifests=("requirements.txt", "pyproject.toml", "Pipfile"),
        lockfiles=("uv.lock", "poetry.lock", "Pipfile.lock"),
        resolvers=(UvLockResolver(), PoetryLockResolver(), PipenvLockResolver()),
        static_parsers={
            "requirements.txt": parse_requirements_txt,
            "pyproject.toml": parse_pyproject_toml,
            "Pipfile": parse_pipfile,
        },
        advisor=python_lock_advisor,
    ),
    ResolverProfile(
        ecosystem="Rust",
        osv_ecosystem="crates.io",
        manifests=("Cargo.toml",),
        lockfiles=("Cargo.lock",),
        resolvers=(CargoLockResolver(), CargoMetadataResolver()),
        static_parsers={"Cargo.toml": parse_cargo_toml},
    ),
    ResolverProfile(
        ecosystem="Go",
        osv_ecosystem="Go",
        manifests=("go.mod",),
        lockfiles=(),
        resolvers=(GoListResolver(),),
        static_parsers={"go.mod": parse_go_mod},
    ),
]

PROFILES_BY_ECOSYSTEM = {profile.ecosystem: profile for profile in PROFILES}

# Derived from the registry so a new ecosystem needs no second list.
FILE_PARSERS = {
    name: parser
    for profile in PROFILES
    for name, parser in profile.static_parsers.items()
}
DETECTION_ORDER = [name for profile in PROFILES for name in profile.detection]

PROFILE_FOR_FILE = {
    name: profile for profile in PROFILES for name in profile.detection
}

# Parsers that accept the scan target environment and the version resolver.
_ENVIRONMENT_AWARE = {
    parse_requirements_txt,
    parse_pyproject_toml,
    parse_pipfile,
    parse_pipfile_lock,
}

# Patterns tried when a named file is not one of the exact manifest names.
FILE_PATTERNS = [
    (lambda n: n.endswith("pom.xml"),          parse_pom_xml),
    (lambda n: n.endswith("package.json"),     parse_package_json),
    (lambda n: n.endswith("requirements.txt"), parse_requirements_txt),
    (lambda n: n.endswith(".gradle") or n.endswith(".gradle.kts"),
     parse_build_gradle),
    (lambda n: n == "Pipfile.lock",            parse_pipfile_lock),
    (lambda n: n == "Pipfile",                 parse_pipfile),
    (lambda n: n.endswith("pyproject.toml"),   parse_pyproject_toml),
    (lambda n: n.endswith("Cargo.toml"),       parse_cargo_toml),
    (lambda n: n == "go.mod",                  parse_go_mod),
]


def _parser_for_file(path: Path):
    """Return the appropriate static parser for a file, or None."""
    name = path.name
    if name in FILE_PARSERS:
        return FILE_PARSERS[name]
    for matcher, parser in FILE_PATTERNS:
        if matcher(name):
            return parser
    return None


def _run_parser(parser, path: Path, options: ScanOptions) -> ParseReport:
    kwargs = options.python_parser_kwargs() if parser in _ENVIRONMENT_AWARE else {}
    try:
        return parser(path, **kwargs)
    except Exception as e:  # a broken manifest must not abort the whole scan
        return _read_error(path, e)


def _dedupe(deps: list) -> list:
    """
    Collapse identical records into one, keeping every source they came from.

    The specifier is part of the key so that two unresolved requirements with
    different constraints are not silently merged into one.  Where the same
    resolved package/version does appear in several manifests -- the normal
    case across the modules of one build -- it becomes a single OSV query, and
    the other manifests are recorded on the surviving record.
    """
    first_seen: dict = {}
    unique = []
    for dep in deps:
        key = (dep.ecosystem, dep.name, dep.version, dep.specifier)
        kept = first_seen.get(key)
        if kept is None:
            first_seen[key] = dep
            unique.append(dep)
            continue
        if dep.source_file not in kept.sources:
            kept.also_used_by.append(dep.source_file)
        # Declared anywhere means the package is a direct dependency somewhere.
        kept.direct = kept.direct or dep.direct
    return unique


def resolution_context(profile: ResolverProfile, project_dir: Path,
                       options: ScanOptions | None = None) -> ResolutionContext:
    """Build the context a resolver sees for one project directory."""
    options = options if options is not None else ScanOptions()
    return ResolutionContext(profile, project_dir,
                             profile.files_in(project_dir), options)


def scan_project(project_dir: Path, options: ScanOptions,
                 profiles=None) -> tuple:
    """Run every applicable ecosystem profile over one directory."""
    report = ParseReport()
    for profile in profiles or PROFILES:
        files = profile.files_in(project_dir)
        if not files:
            continue
        ctx = ResolutionContext(profile, project_dir, files, options)
        sub, records = profile.scan(ctx)
        report.merge(sub)
        report.records.extend(records)
    return report


def scan_named_file(path: Path, options: ScanOptions) -> ParseReport:
    """
    Scan one file the user named explicitly.

    A named manifest still gets its ecosystem's native resolution: pointing at
    backend/pom.xml should mean the same thing as pointing at backend/.
    """
    profile = PROFILE_FOR_FILE.get(path.name)
    if profile is not None:
        return scan_project(path.parent if str(path.parent) else Path("."),
                            options, profiles=[profile])

    parser = _parser_for_file(path)
    if parser is None:
        return None
    sub = _run_parser(parser, path, options)
    record = ScanRecord("Other", str(path), f"static {path.name} analysis")
    if parser is parse_pom_xml:
        record.warnings.append(MAVEN_NOT_USED)
    _fill_counts(record, sub.dependencies)
    sub.records.append(record)
    return sub


# Never descended into by --recurse: dependency caches, build output and
# virtual environments hold copies of manifests, not projects of their own.
# Hidden directories (.git, .gradle, .venv, ...) are skipped as well.
_RECURSE_SKIP_DIRS = {
    "node_modules", "__pycache__", "build", "dist", "target", "venv",
    "site-packages",
}


def _project_dirs(root: Path, recurse: bool) -> list:
    """The directories to scan under ``root``: just itself, or its whole tree."""
    if not recurse:
        return [root]
    found = []
    for current, subdirs, _ in os.walk(root):
        subdirs[:] = sorted(
            d for d in subdirs
            if not d.startswith(".") and d not in _RECURSE_SKIP_DIRS
        )
        found.append(Path(current))
    return found


def discover_and_parse(paths: list, skip_dev: bool = False,
                       options: ScanOptions | None = None,
                       quiet: bool = False, recurse: bool = False) -> ParseReport:
    options = options or ScanOptions(skip_dev=skip_dev)
    options.skip_dev = skip_dev or options.skip_dev
    report = ParseReport()

    def emit(sub: ParseReport) -> None:
        report.merge(sub)
        if not quiet:
            for record in sub.records:
                print_scan_record(record, options)

    for p in paths:
        if p.is_dir():
            found_any = False
            for project_dir in _project_dirs(p, recurse):
                sub = scan_project(project_dir, options)
                if sub.records:
                    found_any = True
                    emit(sub)
            if not found_any and not quiet:
                suffix = " or its subdirectories" if recurse else ""
                console.print(
                    f"[yellow]Warning:[/yellow] No supported manifest found in {p}{suffix}"
                )
        elif p.is_file():
            sub = scan_named_file(p, options)
            if sub is None:
                if not quiet:
                    console.print(f"[yellow]Warning:[/yellow] Unsupported file: {p}")
                continue
            emit(sub)
        else:
            report.issues.append(
                ParseIssue("parse_error", "error", f"Path not found: {p}", str(p))
            )
            if not quiet:
                console.print(f"[red]Error:[/red] Path not found: {p}")

    if options.skip_dev:
        before = len(report.dependencies)
        report.dependencies = [d for d in report.dependencies if not d.is_dev]
        skipped = before - len(report.dependencies)
        if skipped and not quiet:
            console.print(f"\n  [dim]Skipped {skipped} dev dependencies[/dim]")

    report.dependencies = _dedupe(report.dependencies)
    report.inactive = _dedupe(report.inactive)
    return report


# ---------------------------------------------------------------------------
# OSV API
# ---------------------------------------------------------------------------


def _normalise_severity(raw: str) -> str:
    raw = raw.upper().strip()
    return _SEVERITY_ALIASES.get(raw, raw)


def _extract_severity(vuln: dict) -> tuple:
    """
    Return (severity_label, cvss_score_or_None) from a full OSV vuln record.

    OSV full records carry:
      severity[].score  — CVSS vector string (e.g. 'CVSS:3.1/AV:N/...')
      database_specific.severity — qualitative label ('MODERATE', 'HIGH', ...)
    """
    severity = "UNKNOWN"
    score = None

    # Primary: qualitative label in database_specific (e.g. GitHub Advisory DB)
    db_sev = _normalise_severity(
        vuln.get("database_specific", {}).get("severity", "")
    )
    if db_sev in SEVERITY_ORDER:
        severity = db_sev

    # Also scan severity[] for CVSS vectors; extract qualitative rating if possible.
    # CVSS v3 vectors embed the severity in the vector itself via environmental
    # metrics, but the simplest reliable signal is still the database label above.
    # We try a quick heuristic: AV:N + (CI/AI:H) → HIGH/CRITICAL range.
    for sev_entry in vuln.get("severity", []):
        vector = sev_entry.get("score", "")
        if not vector.startswith("CVSS"):
            # Might be a numeric score directly
            try:
                score = float(vector)
                if score >= 9.0:
                    severity = "CRITICAL"
                elif score >= 7.0:
                    severity = "HIGH"
                elif score >= 4.0:
                    severity = "MEDIUM"
                else:
                    severity = "LOW"
            except (ValueError, TypeError):
                pass

    return severity, score


def _fetch_vuln_detail(vuln_id: str, session: requests.Session) -> dict | None:
    try:
        resp = session.get(OSV_VULN_URL.format(vuln_id), timeout=15)
        resp.raise_for_status()
        return resp.json()
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Cache  (~/.checkDeps/cache.json, TTL = 2 days)
# ---------------------------------------------------------------------------

# Cache schema:
#   { "<ecosystem>::<name>::<version>": {"expires": <unix_ts>, "vulns": [...]} }
# Each "vulns" entry is a Vulnerability serialised as a plain dict.

def _cache_key(dep: "Dependency") -> str:
    return f"{dep.ecosystem}::{dep.name}::{dep.version}"


def _load_cache() -> dict:
    try:
        return json.loads(CACHE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_cache(cache: dict) -> None:
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        now = time.time()
        pruned = {k: v for k, v in cache.items() if v.get("expires", 0) > now}
        CACHE_FILE.write_text(json.dumps(pruned), encoding="utf-8")
    except Exception as e:
        console.print(f"[yellow]Warning:[/yellow] Could not write cache: {e}")


def clear_cache() -> None:
    try:
        if CACHE_FILE.exists():
            CACHE_FILE.unlink()
            console.print(f"[green]Cache cleared:[/green] {CACHE_FILE}")
        else:
            console.print(f"[dim]Cache is already empty ({CACHE_FILE})[/dim]")
    except Exception as e:
        console.print(f"[red]Error:[/red] Could not clear cache: {e}")
        sys.exit(1)


def _vulns_from_cache(entry: dict) -> list:
    return [
        Vulnerability(
            vuln_id=v["vuln_id"],
            summary=v["summary"],
            severity=v["severity"],
            cvss_score=v["cvss_score"],
            aliases=v["aliases"],
            published=v["published"],
            fixed_versions=v.get("fixed_versions", []),
        )
        for v in entry["vulns"]
    ]


def _vulns_to_cache(vulns: list) -> list:
    return [
        {
            "vuln_id": v.vuln_id,
            "summary": v.summary,
            "severity": v.severity,
            "cvss_score": v.cvss_score,
            "aliases": v.aliases,
            "published": v.published,
            "fixed_versions": v.fixed_versions,
        }
        for v in vulns
    ]



# ---------------------------------------------------------------------------
# Advisory range matching (PEP 440)
# ---------------------------------------------------------------------------

# The lowest version PEP 440 can express; stands in for OSV's `introduced: "0"`.
_BEGINNING_OF_TIME = Version("0.dev0")


def _osv_range_contains(osv_range: dict, target: Version):
    """
    Evaluate one OSV range against a version.

    Returns True/False, or None when the range cannot be evaluated locally
    (a GIT range, or a bound that is not a PEP 440 version).
    """
    if osv_range.get("type") not in ("ECOSYSTEM", "SEMVER"):
        return None

    events = []
    for event in osv_range.get("events", []):
        for kind in ("introduced", "fixed", "last_affected"):
            if kind not in event:
                continue
            raw = event[kind]
            if kind == "introduced" and raw == "0":
                bound = _BEGINNING_OF_TIME
            else:
                try:
                    bound = Version(raw)
                except InvalidVersion:
                    return None
            events.append((bound, kind))
    if not events:
        return None

    affected = False
    for bound, kind in sorted(events, key=lambda item: item[0]):
        if kind == "introduced":
            if target >= bound:
                affected = True
        elif kind == "fixed":
            if target >= bound:
                affected = False
        elif kind == "last_affected":
            if target > bound:
                affected = False
    return affected


def osv_affects(vuln: dict, ecosystem: str, name: str, version: str):
    """
    Does this advisory actually cover ``name==version``?

    Returns True/False, or None when the record cannot be decided locally --
    in which case the API's own verdict stands.  Only PyPI is evaluated here,
    because only PEP 440 comparison is implemented.
    """
    if ecosystem != "PyPI" or not version:
        return None
    try:
        target = Version(version)
    except InvalidVersion:
        return None

    canonical = canonicalize_name(name)
    matched_package = False
    for affected in vuln.get("affected", []):
        package = affected.get("package", {})
        if package.get("ecosystem", "").split(":")[0] != "PyPI":
            continue
        if canonicalize_name(package.get("name", "")) != canonical:
            continue
        matched_package = True

        ranges = affected.get("ranges", [])
        if ranges:
            for osv_range in ranges:
                verdict = _osv_range_contains(osv_range, target)
                if verdict is None:
                    return None
                if verdict:
                    return True
            continue

        listed = affected.get("versions")
        if not listed:
            return None  # nothing to evaluate; do not second-guess the API
        for candidate in listed:
            try:
                if Version(candidate) == target:
                    return True
            except InvalidVersion:
                continue

    return False if matched_package else None


def _upgrade_version_key(ecosystem: str, version: str):
    """Compare PyPI versions and plain numeric releases conservatively."""
    if ecosystem == "PyPI":
        try:
            return Version(version)
        except InvalidVersion:
            return None
    if re.fullmatch(r"v?\d+(?:\.\d+)*", version):
        parts = tuple(int(part) for part in version.lstrip("v").split("."))
        return parts + (0,) * max(0, 8 - len(parts))
    return None


def _fixed_versions(detail: dict, dep: Dependency) -> list:
    versions = set()
    for affected in detail.get("affected", []):
        package = affected.get("package", {})
        name = package.get("name", "")
        if dep.ecosystem == "PyPI":
            name = canonicalize_name(name)
        if name != dep.name or package.get("ecosystem") != dep.ecosystem:
            continue
        for interval in affected.get("ranges", []):
            if interval.get("type") == "GIT":
                continue
            for event in interval.get("events", []):
                if event.get("fixed"):
                    versions.add(event["fixed"])
    return sorted(versions)


def _find_safe_upgrades(deps: list, results: dict) -> None:
    """Verify advisory fix candidates; failed or incomplete queries stay unknown."""
    candidates = {}
    for idx, vulns in results.items():
        dep = deps[idx]
        current = _upgrade_version_key(dep.ecosystem, dep.version or "")
        if current is None or not vulns:
            continue
        ordered = []
        for version in {v for vuln in vulns for v in vuln.fixed_versions}:
            key = _upgrade_version_key(dep.ecosystem, version)
            if key is not None and key > current:
                ordered.append((key, version))
        for _, version in sorted(ordered):
            candidates.setdefault((dep.ecosystem, dep.name, version), []).append(idx)
    keys = list(candidates)
    safe = {}
    if not keys:
        return
    with requests.Session() as session:
        for start in range(0, len(keys), OSV_BATCH_LIMIT):
            batch = keys[start:start + OSV_BATCH_LIMIT]
            try:
                response = session.post(OSV_BATCH_URL, json={"queries": [
                    {"package": {"ecosystem": eco, "name": name}, "version": version}
                    for eco, name, version in batch
                ]}, timeout=30)
                response.raise_for_status()
                answers = response.json().get("results", [])
                if len(answers) != len(batch):
                    continue
                for key, answer in zip(batch, answers):
                    if isinstance(answer, dict) and not answer.get("vulns") and not answer.get("next_page_token") and not answer.get("error"):
                        for idx in candidates[key]:
                            safe.setdefault(idx, key[2])
            except (requests.RequestException, ValueError, TypeError, AttributeError):
                continue
    for idx, version in safe.items():
        for vuln in results[idx]:
            vuln.next_safe_version = version


def query_osv(deps: list, quiet: bool = False) -> dict:
    """
    Two-phase OSV query with a 2-day disk cache.
      Phase 1 -- batch query to get vuln IDs for deps not in cache.
      Phase 2 -- parallel fetch of full vuln records for new unique IDs.
      Phase 3 -- assemble, and re-check each advisory range locally (PEP 440).

    Dependencies with no resolved version are never queried: matching them
    would require a version this tool does not have, and inventing one is
    exactly the bug this contract forbids.  They come back with an empty list
    and are reported as indeterminate.

    Returns {dep_index: [Vulnerability, ...]}.
    """
    results: dict = {i: [] for i in range(len(deps))}
    if not deps:
        return results

    cache = _load_cache()
    now = time.time()
    expires_at = now + CACHE_TTL

    # Split deps into cache hits and misses; skip unresolved ones entirely.
    uncached_indices: list = []
    cache_hits = 0
    for i, dep in enumerate(deps):
        if not dep.resolved:
            continue
        key = _cache_key(dep)
        entry = cache.get(key)
        if (entry and entry.get("expires", 0) > now
                and all("fixed_versions" in v for v in entry.get("vulns", []))):
            results[i] = _vulns_from_cache(entry)
            cache_hits += 1
        else:
            uncached_indices.append(i)

    if cache_hits and not quiet:
        console.print(
            f"  [dim]Cache: {cache_hits} hit(s), {len(uncached_indices)} miss(es)[/dim]"
        )

    if not uncached_indices:
        _find_safe_upgrades(deps, results)
        return results

    # Phase 1: batch query OSV for uncached deps only
    uncached_deps = [deps[i] for i in uncached_indices]
    dep_vuln_ids: dict = {i: [] for i in uncached_indices}

    with requests.Session() as session:
        for batch_start in range(0, len(uncached_deps), OSV_BATCH_LIMIT):
            batch = uncached_deps[batch_start : batch_start + OSV_BATCH_LIMIT]
            payload = {
                "queries": [
                    {
                        "version": dep.version,
                        "package": {"name": dep.name, "ecosystem": dep.ecosystem},
                    }
                    for dep in batch
                ]
            }
            try:
                resp = session.post(OSV_BATCH_URL, json=payload, timeout=30)
                resp.raise_for_status()
            except requests.RequestException as e:
                # A failed batch is a scan gap, not a clean bill of health --
                # say so on stderr even when stdout must stay machine-readable.
                Console(stderr=True).print(f"[red]OSV API error:[/red] {e}")
                continue

            for rel_idx, result in enumerate(resp.json().get("results", [])):
                abs_idx = uncached_indices[batch_start + rel_idx]
                for v in result.get("vulns", []):
                    dep_vuln_ids[abs_idx].append(v["id"])

        # Phase 2: fetch full details for all new unique IDs in parallel
        all_ids = {vid for ids in dep_vuln_ids.values() for vid in ids}
        vuln_details: dict = {}

        with ThreadPoolExecutor(max_workers=OSV_FETCH_WORKERS) as executor:
            futures = {
                executor.submit(_fetch_vuln_detail, vid, session): vid
                for vid in all_ids
            }
            for future in as_completed(futures):
                vid = futures[future]
                detail = future.result()
                if detail:
                    vuln_details[vid] = detail

    # Phase 3: assemble Vulnerability objects and populate cache for misses
    cache_dirty = False
    filtered_out = 0
    for dep_idx, ids in dep_vuln_ids.items():
        dep = deps[dep_idx]
        vulns: list = []
        for vid in ids:
            detail = vuln_details.get(vid)
            if not detail:
                continue
            if osv_affects(detail, dep.ecosystem, dep.name, dep.version) is False:
                filtered_out += 1
                continue
            severity, score = _extract_severity(detail)
            aliases = [a for a in detail.get("aliases", []) if a != vid]
            vulns.append(
                Vulnerability(
                    vuln_id=vid,
                    summary=detail.get("summary", "No description"),
                    severity=severity,
                    cvss_score=score,
                    aliases=aliases,
                    published=detail.get("published", "")[:10],
                    fixed_versions=_fixed_versions(detail, dep),
                )
            )
        results[dep_idx] = vulns
        key = _cache_key(dep)
        cache[key] = {"expires": expires_at, "vulns": _vulns_to_cache(vulns)}
        cache_dirty = True

    if filtered_out and not quiet:
        console.print(
            f"  [dim]Dropped {filtered_out} advisory hit(s) whose affected range "
            f"does not cover the resolved version[/dim]"
        )

    if cache_dirty:
        _save_cache(cache)

    _find_safe_upgrades(deps, results)
    return results


# ---------------------------------------------------------------------------
# Container images
# ---------------------------------------------------------------------------

# A project that ships as containers runs far more than its dependency graph:
# an OS userland, a language runtime and helper binaries nobody chose.  This
# section finds the images a project builds and runs, asks an installed
# container scanner what is vulnerable inside them, and explains the answer in
# checkdeps' own terms.  checkdeps does not match distro packages itself --
# dpkg/apk/rpm ordering and backported fixes are the scanner's job -- and it
# never builds, pulls (without --pull-images), runs or pushes anything.

DEFAULT_IMAGE_TIMEOUT = 600          # seconds, per image
DOCKER_QUERY_TIMEOUT = 120           # seconds, for inspect/config/version calls
TAG_PROBE_LIMIT = 10                 # registry probes per image (rate limits)


class ImageRole:
    RUNTIME = "runtime"          # pulled and run as-is
    BUILT = "built"              # built by the project (compose build:)
    BASE = "base"                # base of a Dockerfile's shipped stage
    BUILD_STAGE = "build-stage"  # base of a builder stage; never shipped


# Lower ranks win when one reference is named in several roles.
_ROLE_RANK = {ImageRole.RUNTIME: 0, ImageRole.BUILT: 1, ImageRole.BASE: 2,
              ImageRole.BUILD_STAGE: 3}


class ImageStatus:
    SCANNED = "scanned"
    NOT_BUILT = "not_built"
    NOT_LOCAL = "not_local"
    SCANNER_FAILED = "scanner_failed"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"


@dataclass
class ImageTarget:
    reference: str                 # e.g. "nginx:1.30-alpine-slim", "interloop-backend-api"
    origin: str                    # "compose" | "dockerfile" | "explicit"
    source_file: str               # compose file or Dockerfile that named it
    line: int | None = None
    service: str | None = None     # compose service name
    role: str = ImageRole.RUNTIME
    stage: str | None = None       # Dockerfile stage name (AS ...)
    profiles: tuple = ()           # compose profiles the service belongs to
    built_from: str | None = None  # for role=built: the Dockerfile's final FROM
    also_named_by: list = field(default_factory=list)
    unresolved: str | None = None  # why the reference could not be determined
    container_name: str | None = None
    compose_project: str | None = None

    @property
    def describe_source(self) -> str:
        where = self.source_file + (f":{self.line}" if self.line else "")
        return f"{self.origin} {where}" + (f" ({self.service})" if self.service else "")


@dataclass
class ImageFinding:
    image: str                    # ImageTarget.reference
    vuln_id: str                  # canonical ID, suffix-free
    aliases: list
    severity: str                 # CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    cvss_score: float | None
    package: str
    package_type: str             # deb | apk | rpm | golang | npm | maven | pypi | ...
    purl: str | None
    installed_version: str
    fixed_version: str | None     # None == no fix published
    fix_state: str                # "fixed" | "not_fixed" | "wont_fix" | "unknown"
    locations: list
    layer: str | None
    origin: str = "unknown"       # os-package | bundled-tool | app-dependency | unknown
    shadowed: bool = False
    summary: str = ""
    published: str = ""
    scanner: str = ""
    from_base_image: bool | None = None
    also_in_manifest_scan: bool = False

    @property
    def fixable(self) -> bool:
        return self.fixed_version is not None

    @property
    def real_locations(self) -> list:
        """Files in the image: no package-database bookkeeping, and no
        provenance paths (remote Scout scans name the source Dockerfile)."""
        return [loc for loc in self.locations
                if loc.startswith("/") and not is_bookkeeping_path(loc)]

    @property
    def display_location(self) -> str:
        real = self.real_locations
        if real:
            return real[0]
        return next((loc for loc in self.locations if loc.startswith("/")), "")


@dataclass
class LocalImage:
    id: str
    repo_digests: list
    created: str
    layers: list                  # RootFS.Layers, oldest first
    architecture: str = ""
    os: str = ""
    working_dir: str = ""


@dataclass
class ImageResult:
    target: ImageTarget
    status: str = ImageStatus.SKIPPED
    reason: str | None = None
    advice: str | None = None
    local: LocalImage | None = None
    remote: bool = False
    findings: list = field(default_factory=list)
    base_layers: list | None = None
    hints: dict = field(default_factory=lambda: {
        "freshness": None, "running_container_outdated": False,
        "tag_candidates": [], "eol": None})
    notes: list = field(default_factory=list)       # shown with --verbose
    command: str | None = None
    output: str = ""
    cached: bool = False
    error_kind: str | None = None


@dataclass
class ContainerOptions:
    """Everything the container scan needs to know, separate from manifests."""

    images: list = field(default_factory=list)
    compose_files: list = field(default_factory=list)
    compose_profiles: list = field(default_factory=lambda: ["*"])
    scanner: str = "auto"
    include_build_stages: bool = False
    fixable_only: bool = False
    show_shadowed: bool = False
    check_freshness: bool = False
    suggest_tags: str | None = None    # None | "minor" | "major"
    check_eol: bool = False
    pull_images: bool = False
    image_timeout: int = DEFAULT_IMAGE_TIMEOUT
    offline: bool = False
    verbose: bool = False
    recurse: bool = False
    discover: bool = True              # look for compose files/Dockerfiles
    min_severity: str = "LOW"
    rerun_hint: str = "checkdeps --containers ."


@dataclass
class ScannerInfo:
    id: str
    display_name: str
    command: ToolCommand
    version: str | None = None
    database_updated: str | None = None
    first_run: bool = False


@dataclass
class ContainerReport:
    scanner: ScannerInfo | None = None
    images: list = field(default_factory=list)       # ImageResult
    unscanned: list = field(default_factory=list)    # dicts
    discovery: list = field(default_factory=list)    # lines for --verbose
    warnings: list = field(default_factory=list)
    missing_tool: MissingTool | None = None
    engine_error: str | None = None
    scanner_error: str | None = None
    targets_found: int = 0

    @property
    def scanner_ran(self) -> bool:
        return any(r.status == ImageStatus.SCANNED for r in self.images)


# ---------------------------------------------------------------------------
# Read-only command guard
# ---------------------------------------------------------------------------

# Every docker invocation goes through run_docker(), which refuses anything not
# on this list.  It is the code-level form of the spec's read-only promise:
# nothing here can build, run, push or recreate, whatever a bug elsewhere asks.
DOCKER_READ_ONLY_COMMANDS = (
    ("version",),
    ("compose", "config"),
    ("image", "inspect"),
    ("inspect",),
    ("history",),
    ("buildx", "imagetools", "inspect"),
    ("scout", "cves"),
    ("scout", "sbom"),
    ("scout", "version"),
)
# Global/compose options that take a value, so the value is not mistaken for
# a subcommand when the argument list is classified.
_DOCKER_VALUE_OPTIONS = {
    "-f", "--file", "--profile", "-p", "--project-name", "--project-directory",
    "--env-file", "--format", "--context", "-c", "--type", "--output", "-o",
    "--platform", "--log-level", "-l", "--host", "-H", "--config",
}


class ContainerCommandRefused(RuntimeError):
    """A docker command outside the read-only allow-list was requested."""


def docker_subcommand(args: list) -> tuple:
    """The positional words of a docker argument list, options skipped."""
    words = []
    skip = False
    for arg in args:
        if skip:
            skip = False
            continue
        if arg.startswith("-"):
            if arg in _DOCKER_VALUE_OPTIONS:
                skip = True
            continue
        words.append(arg)
    return tuple(words)


def docker_command_allowed(args: list, allow_pull: bool = False) -> bool:
    words = docker_subcommand(args)
    if allow_pull and words[:1] == ("pull",):
        return True
    return any(words[:len(allowed)] == allowed
               for allowed in DOCKER_READ_ONLY_COMMANDS)


def run_docker(docker: ToolCommand, args: list, cwd: Path | None = None,
               timeout: int = DOCKER_QUERY_TIMEOUT, allow_pull: bool = False,
               environment: dict | None = None) -> tuple:
    if not docker_command_allowed(args, allow_pull):
        raise ContainerCommandRefused(
            "refusing to run non-read-only command: docker " + " ".join(args))
    return run_tool([*docker.argv, *args], cwd or Path.cwd(), timeout,
                    environment=environment, encoding="utf-8")


def find_docker() -> ToolCommand | None:
    found = shutil.which("docker")
    return ToolCommand([found], found, "path") if found else None


# ---------------------------------------------------------------------------
# Image discovery: Dockerfiles
# ---------------------------------------------------------------------------


@dataclass
class DockerStage:
    index: int
    line: int
    image: str | None            # resolved image reference (None: scratch/stage/unresolved)
    raw: str                     # the reference as written
    name: str | None = None      # AS <name>
    platform: str | None = None
    stage_ref: int | None = None  # index of the earlier stage it builds on
    scratch: bool = False
    unresolved: str | None = None


@dataclass
class DockerfileInfo:
    path: Path
    stages: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    def stage_index(self, target: str | None) -> int | None:
        if not self.stages:
            return None
        if target:
            for stage in self.stages:
                if stage.name and stage.name.lower() == target.lower():
                    return stage.index
        return self.stages[-1].index

    def shipped_chain(self, target: str | None = None) -> list:
        """Stages the shipped stage builds on, shipped stage first."""
        index = self.stage_index(target)
        chain = []
        while index is not None and index not in chain:
            chain.append(index)
            index = self.stages[index].stage_ref
        return chain

    def shipped_base(self, target: str | None = None) -> DockerStage | None:
        """The external image at the bottom of the shipped stage's chain."""
        chain = self.shipped_chain(target)
        return self.stages[chain[-1]] if chain else None


_DOCKERFILE_VARIABLE = re.compile(
    r"\$\{(?P<braced>[A-Za-z_][A-Za-z0-9_]*)(?:(?P<op>:?[-+])(?P<word>[^}]*))?\}"
    r"|\$(?P<bare>[A-Za-z_][A-Za-z0-9_]*)")


def substitute_variables(text: str, values: dict) -> tuple:
    """
    Expand ``$VAR``, ``${VAR}``, ``${VAR:-default}`` and ``${VAR:+alt}``.

    Returns ``(text, unresolved_names)``.  A variable with no value and no
    default is left unresolved rather than replaced with a guess.
    """
    missing: list = []

    def replace(match: re.Match) -> str:
        name = match.group("braced") or match.group("bare")
        op, word = match.group("op"), match.group("word")
        value = values.get(name)
        if op in (":-", "-"):
            if value is None or (op == ":-" and value == ""):
                return word or ""
            return value
        if op in (":+", "+"):
            if value is None or (op == ":+" and value == ""):
                return ""
            return word or ""
        if value is None:
            missing.append(name)
            return match.group(0)
        return value

    text = text.replace("$$", "\x00")
    result = _DOCKERFILE_VARIABLE.sub(replace, text).replace("\x00", "$")
    return result, missing


def _dockerfile_logical_lines(text: str):
    """Join continuations and drop comments, keeping the first line number."""
    buffer: list = []
    start = None
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue          # comments, also inside continuations
        if not stripped and not buffer:
            continue
        if start is None:
            start = number
        if stripped.endswith("\\"):
            buffer.append(stripped[:-1].strip())
            continue
        buffer.append(stripped)
        joined = " ".join(part for part in buffer if part)
        if joined:
            yield start, joined
        buffer, start = [], None
    if buffer:
        joined = " ".join(part for part in buffer if part)
        if joined:
            yield start, joined


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def parse_dockerfile(path: Path, build_args: dict | None = None) -> DockerfileInfo:
    """
    Parse the FROM lines of a Dockerfile, with multi-stage awareness.

    Global ``ARG`` values declared before the first FROM are substituted
    (overridden by Compose ``build.args`` for the args the file declares); an
    ARG with no value leaves the reference unresolved.
    """
    info = DockerfileInfo(path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        info.errors.append(f"could not read {path}: {exc}")
        return info

    build_args = build_args or {}
    global_args: dict = {}
    names: dict = {}
    for number, line in _dockerfile_logical_lines(text):
        instruction, _, rest = line.partition(" ")
        instruction = instruction.upper()
        if instruction == "ARG" and not info.stages:
            for token in rest.split():
                name, sep, value = token.partition("=")
                if name in build_args and build_args[name] is not None:
                    global_args[name] = str(build_args[name])
                elif sep:
                    global_args[name] = _unquote(value)
                else:
                    global_args.setdefault(name, None)
            continue
        if instruction != "FROM":
            continue
        tokens = rest.split()
        platform = None
        while tokens and tokens[0].startswith("--"):
            flag = tokens.pop(0)
            if flag.lower().startswith("--platform="):
                platform = flag.split("=", 1)[1]
        if not tokens:
            info.errors.append(f"{path}:{number}: FROM without an image")
            continue
        raw = tokens[0]
        stage_name = None
        if len(tokens) >= 3 and tokens[1].lower() == "as":
            stage_name = tokens[2]
        stage = DockerStage(index=len(info.stages), line=number, image=None,
                            raw=raw, name=stage_name, platform=platform)
        known = {k: v for k, v in global_args.items() if v is not None}
        resolved_ref, missing = substitute_variables(raw, known)
        if missing:
            stage.unresolved = ("ARG {} has no value".format(", ".join(sorted(set(missing)))))
        elif resolved_ref.lower() == "scratch":
            stage.scratch = True
        elif resolved_ref.lower() in names:
            stage.stage_ref = names[resolved_ref.lower()]
        else:
            stage.image = resolved_ref
        info.stages.append(stage)
        if stage_name:
            names[stage_name.lower()] = stage.index
    return info


DOCKERFILE_NAMES = ("Dockerfile", "Containerfile")


def is_dockerfile_name(name: str) -> bool:
    if name.endswith(".dockerignore"):
        return False
    return (name in DOCKERFILE_NAMES
            or name.startswith(("Dockerfile.", "Containerfile."))
            or name.endswith(".Dockerfile"))


def find_dockerfiles(directory: Path) -> list:
    try:
        entries = sorted(directory.iterdir())
    except OSError:
        return []
    return [entry for entry in entries
            if entry.is_file() and is_dockerfile_name(entry.name)]


# ---------------------------------------------------------------------------
# Image discovery: Compose
# ---------------------------------------------------------------------------

COMPOSE_PRIMARY = ("compose.yaml", "compose.yml",
                   "docker-compose.yaml", "docker-compose.yml")
COMPOSE_OVERRIDES = ("compose.override.yaml", "compose.override.yml",
                     "docker-compose.override.yaml", "docker-compose.override.yml")
_COMPOSE_VARIANT = re.compile(r"^(docker-)?compose\..+\.ya?ml$")


def compose_projects(directory: Path) -> list:
    """
    The Compose projects in a directory, each a list of files read together.

    The primary file goes with its override file, as ``docker compose`` reads
    them.  Variant files (``docker-compose.sonar.yml``) are separate projects.
    """
    projects = []
    primary = next((directory / n for n in COMPOSE_PRIMARY
                    if (directory / n).is_file()), None)
    if primary is not None:
        files = [primary]
        override = next((directory / n for n in COMPOSE_OVERRIDES
                         if (directory / n).is_file()), None)
        if override is not None:
            files.append(override)
        projects.append(files)
    try:
        entries = sorted(directory.iterdir())
    except OSError:
        entries = []
    for entry in entries:
        if (entry.is_file() and _COMPOSE_VARIANT.match(entry.name)
                and entry.name not in COMPOSE_PRIMARY
                and entry.name not in COMPOSE_OVERRIDES):
            projects.append([entry])
    return projects


def _compose_profile_args(profiles: list) -> list:
    args = []
    for profile in profiles or ["*"]:
        args += ["--profile", profile]
    return args


def read_compose_with_engine(docker: ToolCommand, files: list,
                             profiles: list) -> tuple:
    """``docker compose config`` as JSON: (data, error)."""
    args = ["compose"]
    for path in files:
        args += ["-f", str(path)]
    args += _compose_profile_args(profiles)
    args += ["config", "--format", "json"]
    process, error, reason = run_docker(docker, args, cwd=files[0].parent)
    if error is not None:
        return None, reason
    if process.returncode != 0:
        return None, _first_error_line(redact_secrets(process.stderr or ""),
                                       "docker compose config failed")
    try:
        return json.loads(process.stdout), None
    except ValueError:
        return None, "docker compose config did not print JSON"


def read_env_file(path: Path) -> dict:
    values: dict = {}
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return values
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, _, value = line.partition("=")
        name = name.strip()
        if name.startswith("export "):
            name = name[len("export "):].strip()
        values[name] = _unquote(value.strip())
    return values


def _deep_merge(base: dict, override: dict) -> dict:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _compose_project_name(directory: Path) -> str:
    return re.sub(r"[^a-z0-9_-]", "", directory.name.lower()) or "default"


def read_compose_static(files: list, profiles: list) -> tuple:
    """
    Read Compose files without the engine: (data, notes, error).

    Interpolation uses the ``.env`` file next to the first Compose file only;
    a reference that still contains an unset variable is reported as
    unresolved, never guessed.
    """
    try:
        import yaml  # optional: only needed when docker compose is unavailable
    except ImportError:
        return None, [], ("PyYAML is not installed, so Compose files cannot be "
                          "read without docker compose (pip install PyYAML)")
    env = read_env_file(files[0].parent / ".env")
    merged: dict = {}
    for path in files:
        try:
            loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            return None, [], f"could not read {path.name}: {exc}"
        if isinstance(loaded, dict):
            merged = _deep_merge(merged, loaded)
    services = merged.get("services") or {}
    wanted = set(profiles or ["*"])
    data = {"name": merged.get("name") or _compose_project_name(files[0].parent),
            "services": {}}
    for name, service in services.items():
        if not isinstance(service, dict):
            continue
        service_profiles = service.get("profiles") or []
        if service_profiles and "*" not in wanted and not wanted & set(service_profiles):
            continue
        entry = dict(service)
        missing: list = []
        if isinstance(entry.get("image"), str):
            entry["image"], missing = substitute_variables(entry["image"], env)
        build = entry.get("build")
        if isinstance(build, str):
            build = {"context": build}
        if isinstance(build, dict):
            build = dict(build)
            context = substitute_variables(str(build.get("context", ".")), env)[0]
            build["context"] = str((files[0].parent / context).resolve())
            build.setdefault("dockerfile", "Dockerfile")
            entry["build"] = build
        if missing:
            entry["_unresolved"] = sorted(set(missing))
        data["services"][name] = entry
    notes = ["Compose read without the engine: variables were interpolated from "
             f"{files[0].parent / '.env'} only"]
    return data, notes, None


class TargetSet:
    """Image targets deduplicated by reference, like Dependency.also_used_by."""

    def __init__(self):
        self.by_reference: dict = {}
        self.unresolved: list = []

    def add(self, target: ImageTarget) -> ImageTarget:
        if target.unresolved:
            self.unresolved.append(target)
            return target
        existing = self.by_reference.get(target.reference)
        if existing is None:
            self.by_reference[target.reference] = target
            return target
        existing.also_named_by.append(target.describe_source)
        if (target.origin == "explicit"
                or _ROLE_RANK[target.role] < _ROLE_RANK[existing.role]):
            for name in ("origin", "role", "source_file", "line", "service",
                         "stage", "profiles", "built_from", "container_name",
                         "compose_project"):
                setattr(existing, name, getattr(target, name))
        return existing

    def __iter__(self):
        return iter(self.by_reference.values())

    def __len__(self):
        return len(self.by_reference)


@dataclass
class DiscoveryResult:
    targets: TargetSet = field(default_factory=TargetSet)
    # base reference -> built reference whose scan already covers it
    covered_bases: dict = field(default_factory=dict)
    lines: list = field(default_factory=list)
    warnings: list = field(default_factory=list)


def _dockerfile_targets(info: DockerfileInfo, target_stage: str | None,
                        source: str) -> list:
    """Targets for one Dockerfile's base images: base and build-stage roles."""
    chain = set(info.shipped_chain(target_stage))
    out = []
    for stage in info.stages:
        if stage.scratch or stage.stage_ref is not None:
            continue
        role = ImageRole.BASE if stage.index in chain else ImageRole.BUILD_STAGE
        out.append(ImageTarget(
            reference=stage.image or stage.raw, origin="dockerfile",
            source_file=source, line=stage.line, role=role, stage=stage.name,
            unresolved=stage.unresolved))
    return out


def _relative(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except (ValueError, OSError):
        return str(path)


def discover_images(paths: list, options: ContainerOptions,
                    docker: ToolCommand | None) -> DiscoveryResult:
    result = DiscoveryResult()
    seen_dockerfiles: set = set()
    roots = [p for p in paths if p.is_dir()]

    def add_compose(files: list, root: Path) -> None:
        names = ", ".join(_relative(f, root) for f in files)
        data, error = (None, "docker is not installed")
        notes: list = []
        if docker is not None:
            data, error = read_compose_with_engine(docker, files,
                                                   options.compose_profiles)
        if data is None:
            engine_error = error
            data, notes, error = read_compose_static(files, options.compose_profiles)
            if data is None:
                result.warnings.append(f"{names}: {error}")
                return
            notes.insert(0, f"docker compose config unavailable ({engine_error})")
        project = data.get("name") or _compose_project_name(files[0].parent)
        services = data.get("services") or {}
        built = pulled = 0
        for service_name, service in sorted(services.items()):
            source = _relative(files[0], root)
            profiles = tuple(service.get("profiles") or ())
            container = service.get("container_name") or f"{project}-{service_name}-1"
            build = service.get("build")
            image = service.get("image")
            unresolved = None
            if service.get("_unresolved"):
                unresolved = "unset variable {} in image".format(
                    ", ".join(service["_unresolved"]))
            if isinstance(build, dict):
                built += 1
                reference = image or f"{project}-{service_name}"
                context = Path(build.get("context") or files[0].parent)
                dockerfile = Path(build.get("dockerfile") or "Dockerfile")
                dockerfile_path = dockerfile if dockerfile.is_absolute() else context / dockerfile
                built_from = None
                if dockerfile_path.is_file():
                    seen_dockerfiles.add(dockerfile_path.resolve())
                    info = parse_dockerfile(dockerfile_path, build.get("args") or {})
                    result.warnings.extend(info.errors)
                    base = info.shipped_base(build.get("target"))
                    if base is not None:
                        built_from = base.image
                    for base_target in _dockerfile_targets(
                            info, build.get("target"), _relative(dockerfile_path, root)):
                        if base_target.role == ImageRole.BASE and not base_target.unresolved:
                            result.covered_bases.setdefault(base_target.reference, reference)
                            continue
                        result.targets.add(base_target)
                result.targets.add(ImageTarget(
                    reference=reference, origin="compose", source_file=source,
                    service=service_name, role=ImageRole.BUILT, profiles=profiles,
                    built_from=built_from, unresolved=unresolved,
                    container_name=container, compose_project=project))
            elif image:
                pulled += 1
                result.targets.add(ImageTarget(
                    reference=image, origin="compose", source_file=source,
                    service=service_name, role=ImageRole.RUNTIME, profiles=profiles,
                    unresolved=unresolved, container_name=container,
                    compose_project=project))
        profile_text = ", ".join(options.compose_profiles or ["*"])
        result.lines.append(f"compose: {names} (project \"{project}\", profiles: {profile_text})")
        result.lines.append(f"  {len(services)} services -> {built + pulled} images "
                            f"({built} built, {pulled} pulled)")
        result.lines.extend(f"  {note}" for note in notes)

    if options.compose_files:
        files = [Path(f) for f in options.compose_files]
        missing = [str(f) for f in files if not f.is_file()]
        if missing:
            result.warnings.append("compose file not found: " + ", ".join(missing))
        else:
            add_compose(files, files[0].parent)
    elif options.discover:
        for root in roots:
            for directory in _project_dirs(root, options.recurse):
                for files in compose_projects(directory):
                    add_compose(files, root)

    if options.discover:
        standalone = 0
        for root in roots:
            for directory in _project_dirs(root, options.recurse):
                for dockerfile in find_dockerfiles(directory):
                    if dockerfile.resolve() in seen_dockerfiles:
                        continue
                    seen_dockerfiles.add(dockerfile.resolve())
                    standalone += 1
                    info = parse_dockerfile(dockerfile)
                    result.warnings.extend(info.errors)
                    for target in _dockerfile_targets(info, None,
                                                      _relative(dockerfile, root)):
                        result.targets.add(target)
        total = len(seen_dockerfiles)
        if total:
            result.lines.append(f"dockerfiles: {total}"
                                + (f" ({standalone} not built by Compose)" if standalone else ""))

    for reference in options.images:
        result.targets.add(ImageTarget(reference=reference, origin="explicit",
                                       source_file="--image", role=ImageRole.RUNTIME))

    build_only = sorted(t.reference for t in result.targets
                        if t.role == ImageRole.BUILD_STAGE
                        and t.reference not in result.covered_bases)
    if build_only:
        verb = "scanned" if options.include_build_stages else "not scanned"
        result.lines.append(f"build-only bases ({verb}): " + ", ".join(build_only))
    if result.covered_bases:
        result.lines.append("bases covered by their built image: "
                            + ", ".join(sorted(result.covered_bases)))
    for target in result.targets.unresolved:
        result.lines.append(f"unresolved image in {target.describe_source}: "
                            f"{target.reference} ({target.unresolved})")
    return result


# ---------------------------------------------------------------------------
# Local images and the engine
# ---------------------------------------------------------------------------


def engine_status(docker: ToolCommand) -> tuple:
    """(running, server_version, reason)."""
    process, error, reason = run_docker(
        docker, ["version", "--format", "{{.Server.Version}}"], timeout=60)
    if error is not None:
        return False, None, reason
    version = (process.stdout or "").strip()
    if process.returncode != 0 or not version:
        return False, None, ("Docker is installed but the engine is not running "
                             "-- start Docker Desktop (or the docker service)")
    return True, version, None


def inspect_local_image(docker: ToolCommand, reference: str) -> LocalImage | None:
    process, error, _ = run_docker(docker, ["image", "inspect", reference])
    if error is not None or process.returncode != 0:
        return None
    try:
        data = json.loads(process.stdout)
        entry = data[0] if isinstance(data, list) else data
    except (ValueError, IndexError, KeyError, TypeError):
        return None
    return LocalImage(
        id=entry.get("Id") or "",
        repo_digests=list(entry.get("RepoDigests") or []),
        created=entry.get("Created") or "",
        layers=list((entry.get("RootFS") or {}).get("Layers") or []),
        architecture=entry.get("Architecture") or "",
        os=entry.get("Os") or "",
        working_dir=((entry.get("Config") or {}).get("WorkingDir") or ""),
    )


# ---------------------------------------------------------------------------
# Scanner output normalization
# ---------------------------------------------------------------------------


class ScannerOutputError(ValueError):
    """Scanner output that could not be decoded or parsed (OUTPUT_INVALID)."""


_IMAGE_SEVERITY_ALIASES = {
    "MODERATE": "MEDIUM", "IMPORTANT": "HIGH", "NEGLIGIBLE": "LOW",
    "UNSPECIFIED": "UNKNOWN", "NONE": "UNKNOWN", "": "UNKNOWN",
}


def normalise_image_severity(raw, notes: list | None = None) -> str:
    value = str(raw or "").strip().upper()
    value = _IMAGE_SEVERITY_ALIASES.get(value, value)
    if value not in SEVERITY_ORDER:
        if notes is not None:
            notes.append(f"unknown severity {raw!r} reported as UNKNOWN")
        return "UNKNOWN"
    return value


def parse_purl(purl: str | None) -> dict:
    """Split ``pkg:type/namespace/name@version?qualifiers#subpath``."""
    out = {"type": "", "namespace": "", "name": "", "version": "", "qualifiers": {}}
    if not purl or not purl.startswith("pkg:"):
        return out
    body = purl[4:].split("#", 1)[0]
    body, _, query = body.partition("?")
    if "@" in body:
        body, _, version = body.rpartition("@")
        out["version"] = unquote(version)
    parts = [unquote(p) for p in body.strip("/").split("/") if p]
    if parts:
        out["type"] = parts[0].lower()
    if len(parts) >= 2:
        out["name"] = parts[-1]
        out["namespace"] = "/".join(parts[1:-1])
    for pair in query.split("&") if query else []:
        key, _, value = pair.partition("=")
        out["qualifiers"][unquote(key)] = unquote(value)
    return out


def purl_base(purl: str | None) -> str:
    """A purl without qualifiers or subpath, decoded, for comparisons."""
    if not purl:
        return ""
    return unquote(purl.split("#", 1)[0].split("?", 1)[0])


def package_display_name(ptype: str, namespace: str, name: str) -> str:
    if not namespace:
        return name
    if ptype in ("golang", "npm"):
        return f"{namespace}/{name}"
    if ptype == "maven":
        return f"{namespace}:{name}"
    return name


_RULE_SUFFIX = re.compile(r"_\d+$")


def canonical_vuln_id(rule_id: str) -> str:
    """``CVE-2026-1965_1`` -> ``CVE-2026-1965``."""
    return _RULE_SUFFIX.sub("", rule_id or "")


def _no_fix(value) -> str | None:
    text = str(value or "").strip()
    if not text or text.lower() in ("not fixed", "none", "n/a", "unknown"):
        return None
    return text


def decode_scanner_output(raw: bytes):
    """Scanner output is UTF-8 whatever the locale says; parse strictly."""
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ScannerOutputError(f"scanner output is not UTF-8: {exc}") from exc
    try:
        return json.loads(text)
    except ValueError as exc:
        raise ScannerOutputError(f"scanner output is not valid JSON: {exc}") from exc


_SARIF_MESSAGE_FIELD = re.compile(r"^\s*(Package|Fixed version)\s*:\s*(.*?)\s*$",
                                  re.MULTILINE)


def _finding_from_purl(image: str, vuln_id: str, purl: str | None,
                       fallback_name: str = "", fallback_version: str = "",
                       fallback_type: str = "") -> dict:
    parsed = parse_purl(purl)
    ptype = parsed["type"] or fallback_type or "unknown"
    return {
        "image": image, "vuln_id": vuln_id, "purl": purl,
        "package_type": ptype,
        "package": (package_display_name(ptype, parsed["namespace"], parsed["name"])
                    or fallback_name or "(unknown)"),
        "installed_version": parsed["version"] or fallback_version or "",
    }


def parse_scout_sarif(raw: bytes, image: str = "", notes: list | None = None) -> list:
    """Docker Scout SARIF 2.1.0 -> ImageFinding list (one per result)."""
    notes = notes if notes is not None else []
    doc = decode_scanner_output(raw)
    findings = []
    for run in (doc.get("runs") or []) if isinstance(doc, dict) else []:
        rules = (((run.get("tool") or {}).get("driver") or {}).get("rules") or [])
        by_id = {rule.get("id"): rule for rule in rules if isinstance(rule, dict)}
        results = run.get("results") or []
        covered: set = set()
        for result in results:
            if not isinstance(result, dict):
                continue
            rule_id = result.get("ruleId") or ""
            index = result.get("ruleIndex")
            rule = (rules[index] if isinstance(index, int) and 0 <= index < len(rules)
                    and rules[index].get("id") == rule_id else by_id.get(rule_id, {}))
            covered.add(rule_id)
            message = ((result.get("message") or {}).get("text") or "")
            message_fields = {k.lower(): v for k, v in _SARIF_MESSAGE_FIELD.findall(message)}
            props = rule.get("properties") or {}
            purl = message_fields.get("package") or next(iter(props.get("purls") or []), None)
            fixed = message_fields.get("fixed version", props.get("fixed_version"))
            locations = []
            for loc in result.get("locations") or []:
                uri = (((loc or {}).get("physicalLocation") or {})
                       .get("artifactLocation") or {}).get("uri")
                if uri and uri not in locations:
                    locations.append(uri)
            findings.append(_scout_finding(image, rule, rule_id, purl, fixed,
                                           locations, notes))
        # Rules with no result at all still name their packages.
        for rule in rules:
            if not isinstance(rule, dict) or rule.get("id") in covered:
                continue
            props = rule.get("properties") or {}
            for purl in props.get("purls") or [None]:
                findings.append(_scout_finding(image, rule, rule.get("id") or "",
                                               purl, props.get("fixed_version"),
                                               [], notes))
    return findings


def _scout_finding(image, rule, rule_id, purl, fixed, locations, notes) -> ImageFinding:
    props = rule.get("properties") or {}
    severity_raw = props.get("cvssV3_severity") or next(iter(props.get("tags") or []), "")
    try:
        score = float(props.get("security-severity"))
    except (TypeError, ValueError):
        score = None
    help_text = ((rule.get("help") or {}).get("text") or "").strip()
    short = ((rule.get("shortDescription") or {}).get("text") or "").strip()
    summary = help_text.splitlines()[0] if help_text else (short.splitlines()[0] if short else "")
    vuln_id = canonical_vuln_id(rule_id)
    if summary == vuln_id or summary == rule_id:
        summary = ""
    base = _finding_from_purl(image, vuln_id, purl)
    fixed_version = _no_fix(fixed)
    if fixed_version:
        fix_state = "fixed"
    elif str(fixed or "").strip().lower() == "not fixed":
        fix_state = "not_fixed"
    else:
        fix_state = "unknown"
    return ImageFinding(
        **base, aliases=[], severity=normalise_image_severity(severity_raw, notes),
        cvss_score=score, fixed_version=fixed_version, fix_state=fix_state,
        locations=locations, layer=None, summary=summary, scanner="scout")


_TRIVY_STATUS = {
    "fixed": "fixed", "affected": "not_fixed", "fix_deferred": "not_fixed",
    "will_not_fix": "wont_fix", "end_of_life": "wont_fix",
}
_TRIVY_TYPES = {
    "gobinary": "golang", "gomod": "golang", "node-pkg": "npm", "npm": "npm",
    "yarn": "npm", "pnpm": "npm", "jar": "maven", "pom": "maven",
    "gradle": "maven", "python-pkg": "pypi", "pip": "pypi", "pipenv": "pypi",
    "poetry": "pypi", "uv": "pypi", "cargo": "cargo", "rustbinary": "cargo",
    "gemspec": "gem", "bundler": "gem", "composer": "composer", "nuget": "nuget",
    "alpine": "apk", "wolfi": "apk", "chainguard": "apk", "debian": "deb",
    "ubuntu": "deb", "redhat": "rpm", "centos": "rpm", "rocky": "rpm",
    "alma": "rpm", "amazon": "rpm", "oracle": "rpm", "fedora": "rpm",
    "suse": "rpm", "opensuse": "rpm", "photon": "rpm", "azurelinux": "rpm",
    "cbl-mariner": "rpm",
}
_TRIVY_BINARY_TYPES = {"gobinary", "rustbinary"}


def _abs_path(path: str) -> str:
    return path if not path or path.startswith("/") else "/" + path


def parse_trivy_json(raw: bytes, image: str = "", notes: list | None = None) -> list:
    """Trivy ``--format json`` -> ImageFinding list."""
    notes = notes if notes is not None else []
    doc = decode_scanner_output(raw)
    findings = []
    for result in (doc.get("Results") or []) if isinstance(doc, dict) else []:
        result_class = result.get("Class") or ""
        result_type = (result.get("Type") or "").lower()
        target = result.get("Target") or ""
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            purl = (vuln.get("PkgIdentifier") or {}).get("PURL")
            fallback_type = _TRIVY_TYPES.get(result_type, result_type)
            base = _finding_from_purl(
                image, vuln.get("VulnerabilityID") or "", purl,
                vuln.get("PkgName") or "", vuln.get("InstalledVersion") or "",
                fallback_type)
            if not purl:
                base["package"] = vuln.get("PkgName") or base["package"]
            location = vuln.get("PkgPath") or ""
            if not location and result_class == "lang-pkgs" and (
                    result_type in _TRIVY_BINARY_TYPES or "/" in target):
                location = target
            scores = []
            for source in (vuln.get("CVSS") or {}).values():
                if isinstance(source, dict):
                    for key in ("V3Score", "V40Score", "V2Score"):
                        if isinstance(source.get(key), (int, float)):
                            scores.append(float(source[key]))
                            break
            status = (vuln.get("Status") or "").lower()
            fixed = _no_fix(vuln.get("FixedVersion"))
            findings.append(ImageFinding(
                **base, aliases=list(vuln.get("VendorIDs") or []),
                severity=normalise_image_severity(vuln.get("Severity"), notes),
                cvss_score=max(scores) if scores else None,
                fixed_version=fixed,
                fix_state=_TRIVY_STATUS.get(status, "fixed" if fixed else "unknown"),
                locations=[_abs_path(location)] if location else [],
                layer=(vuln.get("Layer") or {}).get("DiffID"),
                summary=vuln.get("Title") or "",
                published=(vuln.get("PublishedDate") or "")[:10],
                scanner="trivy"))
    return findings


_GRYPE_STATE = {"fixed": "fixed", "not-fixed": "not_fixed",
                "wont-fix": "wont_fix", "unknown": "unknown"}
_GRYPE_TYPES = {"go-module": "golang", "java-archive": "maven", "python": "pypi",
                "rust-crate": "cargo", "gem": "gem", "npm": "npm", "apk": "apk",
                "deb": "deb", "rpm": "rpm", "dotnet": "nuget", "php-composer": "composer"}


def parse_grype_json(raw: bytes, image: str = "", notes: list | None = None) -> list:
    """Grype ``-o json`` -> ImageFinding list."""
    notes = notes if notes is not None else []
    doc = decode_scanner_output(raw)
    findings = []
    for match in (doc.get("matches") or []) if isinstance(doc, dict) else []:
        if not isinstance(match, dict):
            continue
        vuln = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        base = _finding_from_purl(
            image, vuln.get("id") or "", artifact.get("purl") or None,
            artifact.get("name") or "", artifact.get("version") or "",
            _GRYPE_TYPES.get(artifact.get("type") or "", artifact.get("type") or ""))
        if artifact.get("name") and not artifact.get("purl"):
            base["package"] = artifact["name"]
        fix = vuln.get("fix") or {}
        fixed = _no_fix(next(iter(fix.get("versions") or []), None))
        scores = [((c or {}).get("metrics") or {}).get("baseScore")
                  for c in vuln.get("cvss") or []]
        scores = [float(s) for s in scores if isinstance(s, (int, float))]
        aliases = [r.get("id") for r in match.get("relatedVulnerabilities") or []
                   if isinstance(r, dict) and r.get("id") and r.get("id") != vuln.get("id")]
        locations, layer = [], None
        for loc in artifact.get("locations") or []:
            path = (loc or {}).get("path")
            if path and path not in locations:
                locations.append(path)
            layer = layer or (loc or {}).get("layerID")
        description = (vuln.get("description") or "").strip()
        findings.append(ImageFinding(
            **base, aliases=list(dict.fromkeys(aliases)),
            severity=normalise_image_severity(vuln.get("severity"), notes),
            cvss_score=max(scores) if scores else None,
            fixed_version=fixed,
            fix_state=_GRYPE_STATE.get((fix.get("state") or "").lower(),
                                       "fixed" if fixed else "unknown"),
            locations=locations, layer=layer,
            summary=description.splitlines()[0] if description else "",
            scanner="grype"))
    return findings


def grype_database_built(raw: bytes) -> str | None:
    try:
        doc = decode_scanner_output(raw)
    except ScannerOutputError:
        return None
    db = ((doc.get("descriptor") or {}).get("db") or {}) if isinstance(doc, dict) else {}
    return db.get("built") or (db.get("status") or {}).get("built")


# ---------------------------------------------------------------------------
# Post-processing: dedupe, shadowed files, attribution
# ---------------------------------------------------------------------------

# Package-database bookkeeping is where a scanner *learned* about a package,
# not a file anyone executes.  Never chosen as the display location, and never
# enough on its own to decide whether a finding is shadowed.
_BOOKKEEPING_PATH = re.compile(
    r"^/?(usr/share/doc/[^/]+/copyright|lib/apk/db/installed"
    r"|var/lib/dpkg/(status|status\.d/.*|info/.*)"
    r"|var/lib/rpm/.*|usr/lib/sysimage/rpm/.*)$")


def is_bookkeeping_path(path: str) -> bool:
    return bool(_BOOKKEEPING_PATH.match(path or ""))


# Who should fix a finding.  One registry, so the heuristics live in one place.
CONTAINER_ATTRIBUTION = {
    "os_package_types": ("deb", "apk", "rpm", "alpm"),
    # Toolchains the base image ships, which the project did not install.
    "bundled_tool_prefixes": (
        "/usr/local/lib/node_modules/npm/", "/usr/local/lib/node_modules/corepack/",
        "/usr/local/lib/node_modules/yarn/", "/usr/lib/node_modules/npm/",
        "/usr/lib/node_modules/corepack/", "/opt/yarn-", "/usr/local/go/",
        "/opt/java/openjdk/",
    ),
    "system_binary_dirs": ("/usr/local/bin/", "/usr/local/sbin/", "/usr/bin/",
                           "/usr/sbin/", "/bin/", "/sbin/"),
    # Helper binaries images carry but applications never are.
    "helper_binaries": ("gosu", "su-exec", "tini", "dumb-init", "pebble",
                        "yq", "confd", "dockerize", "gomplate", "docker-gen",
                        "supercronic", "catatonit"),
    # Where applications conventionally live; the image's WORKDIR is added.
    "app_prefixes": ("/app/", "/srv/", "/usr/src/app/", "/opt/app/",
                     "/home/app/", "/workspace/", "/code/"),
    "system_node_modules": ("/usr/local/lib/node_modules/", "/usr/lib/node_modules/"),
}

ORIGIN_SHORT = {"os-package": "OS", "bundled-tool": "bundled",
                "app-dependency": "app", "unknown": "?"}


def attribute_origin(finding: ImageFinding, working_dir: str = "") -> str:
    reg = CONTAINER_ATTRIBUTION
    if finding.package_type in reg["os_package_types"]:
        return "os-package"
    paths = finding.real_locations or finding.locations
    if any(p.startswith(reg["bundled_tool_prefixes"]) for p in paths):
        return "bundled-tool"
    for path in paths:
        directory, _, name = path.rpartition("/")
        if (directory + "/").startswith(reg["system_binary_dirs"]) and \
                (directory + "/") in reg["system_binary_dirs"] and \
                name in reg["helper_binaries"]:
            return "bundled-tool"
    app_prefixes = reg["app_prefixes"]
    if working_dir and working_dir not in ("/", ""):
        app_prefixes = app_prefixes + (working_dir.rstrip("/") + "/",)
    if any(p.startswith(app_prefixes) for p in paths):
        return "app-dependency"
    if any("/node_modules/" in p and not p.startswith(reg["system_node_modules"])
           for p in paths):
        return "app-dependency"
    if finding.from_base_image is True and paths:
        return "bundled-tool"
    if finding.from_base_image is False and paths:
        return "app-dependency"
    return "unknown"


def dedupe_image_findings(findings: list) -> list:
    """One finding per (vuln_id, package, installed_version), locations merged."""
    merged: dict = {}
    for finding in findings:
        key = (finding.vuln_id, finding.package, finding.installed_version)
        existing = merged.get(key)
        if existing is None:
            finding.locations = list(dict.fromkeys(finding.locations))
            merged[key] = finding
            continue
        for loc in finding.locations:
            if loc not in existing.locations:
                existing.locations.append(loc)
        for alias in finding.aliases:
            if alias not in existing.aliases:
                existing.aliases.append(alias)
        if SEVERITY_ORDER.get(finding.severity, 4) < SEVERITY_ORDER.get(existing.severity, 4):
            existing.severity = finding.severity
        if existing.cvss_score is None:
            existing.cvss_score = finding.cvss_score
        if existing.fixed_version is None and finding.fixed_version is not None:
            existing.fixed_version, existing.fix_state = finding.fixed_version, finding.fix_state
        existing.layer = existing.layer or finding.layer
        existing.summary = existing.summary or finding.summary
    return list(merged.values())


@dataclass
class SbomIndex:
    """What a scanner SBOM says about which layer wrote which file."""

    layer_of: dict = field(default_factory=dict)        # (purl_base, path) -> diff_id
    shadowed: set = field(default_factory=set)          # (purl_base, path)
    layer_by_purl: dict = field(default_factory=dict)   # purl_base -> diff_id


def index_scout_sbom(raw: bytes) -> SbomIndex:
    """
    Index ``docker scout sbom --format json``.

    Each artifact location carries the layer ordinal that provides it.  When
    one path is provided by several packages, everything below the newest
    layer writing that path has been overwritten and cannot run.
    """
    doc = decode_scanner_output(raw)
    index = SbomIndex()
    entries = []
    for artifact in (doc.get("artifacts") or []) if isinstance(doc, dict) else []:
        base = purl_base(artifact.get("purl"))
        for loc in artifact.get("locations") or []:
            path = (loc or {}).get("path")
            if not path:
                continue
            ordinal = loc.get("ordinal")
            entries.append((base, path, ordinal if isinstance(ordinal, int) else None,
                            loc.get("digest"), loc.get("diff_id")))
            if loc.get("diff_id"):
                index.layer_of.setdefault((base, path), loc["diff_id"])
                index.layer_by_purl.setdefault(base, loc["diff_id"])
    newest: dict = {}
    for base, path, ordinal, digest, _ in entries:
        if ordinal is None or is_bookkeeping_path(path):
            continue
        if path not in newest or ordinal > newest[path][0]:
            newest[path] = (ordinal, digest, base)
    for base, path, ordinal, digest, _ in entries:
        top = newest.get(path)
        if top is None or ordinal is None:
            continue
        if ordinal < top[0] and (top[1] != digest or top[2] != base):
            index.shadowed.add((base, path))
    return index


def apply_sbom_index(findings: list, index: SbomIndex) -> None:
    for finding in findings:
        base = purl_base(finding.purl)
        real = finding.real_locations
        if finding.layer is None:
            for path in real + finding.locations:
                if (base, path) in index.layer_of:
                    finding.layer = index.layer_of[(base, path)]
                    break
            else:
                finding.layer = index.layer_by_purl.get(base)
        if real and all((base, path) in index.shadowed for path in real):
            finding.shadowed = True


def apply_layer_shadowing(findings: list, layers: list) -> None:
    """
    Shadowing from layer-aware findings (Trivy, Grype): a path some later
    layer provides again, with a different package version, is overwritten.
    """
    if not layers:
        return
    order = {layer: i for i, layer in enumerate(layers)}
    newest: dict = {}
    for finding in findings:
        rank = order.get(finding.layer)
        if rank is None:
            continue
        for path in finding.real_locations:
            identity = (finding.package, finding.installed_version)
            if path not in newest or rank > newest[path][0]:
                newest[path] = (rank, identity)
    for finding in findings:
        rank = order.get(finding.layer)
        real = finding.real_locations
        if rank is None or not real:
            continue
        identity = (finding.package, finding.installed_version)
        if all(path in newest and newest[path][0] > rank and newest[path][1] != identity
               for path in real):
            finding.shadowed = True


def _manifest_index(report: "ParseReport | None") -> set:
    known: set = set()
    if report is None:
        return known
    for dep in report.dependencies:
        if dep.version:
            known.add((dep.name.lower(), dep.version))
            known.add((canonicalize_name(dep.name), dep.version))
    return known


def postprocess_findings(result: ImageResult, report: "ParseReport | None") -> None:
    known = _manifest_index(report)
    base_layers = set(result.base_layers) if result.base_layers else None
    working_dir = result.local.working_dir if result.local else ""
    for finding in result.findings:
        if base_layers is not None and finding.layer:
            finding.from_base_image = finding.layer in base_layers
        finding.origin = attribute_origin(finding, working_dir)
        if finding.origin == "app-dependency" and known:
            names = {finding.package.lower(), canonicalize_name(finding.package)}
            finding.also_in_manifest_scan = any(
                (name, finding.installed_version) in known for name in names)


def visible_findings(result: ImageResult, options: ContainerOptions,
                     min_severity: str | None = None) -> list:
    """Findings after --show-shadowed, --fixable-only and (optionally) severity."""
    findings = result.findings
    if not options.show_shadowed:
        findings = [f for f in findings if not f.shadowed]
    if options.fixable_only:
        findings = [f for f in findings if f.fixable]
    if min_severity:
        threshold = SEVERITY_ORDER.get(min_severity.upper(), 4)
        findings = [f for f in findings if SEVERITY_ORDER.get(f.severity, 4) <= threshold]
    return findings


def severity_counts(findings: list) -> dict:
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity if finding.severity in counts else "UNKNOWN"] += 1
    return counts


# ---------------------------------------------------------------------------
# Scanner registry
# ---------------------------------------------------------------------------


@dataclass
class ScannerProfile:
    id: str                    # "scout" | "trivy" | "grype"
    display_name: str
    tool_id: str               # key into TOOLS for install help
    detect: Callable           # (docker, options) -> ScannerInfo | None
    command: Callable          # (info, reference, remote, out_path, options) -> (argv, env)
    parse: Callable            # (raw bytes, image, notes) -> list[ImageFinding]
    supports_offline: bool
    supports_remote: bool      # can scan without the image being local
    min_version: str | None = None
    needs_engine: bool = False
    data_note: str = ""


def _first_json(text: str):
    try:
        return json_objects(text)[0]
    except ValueError:
        return None


def _detect_trivy(docker, options) -> ScannerInfo | None:
    found = shutil.which("trivy")
    if not found:
        return None
    command = ToolCommand([found], found, "path")
    info = ScannerInfo("trivy", "Trivy", command)
    process, error, _ = run_tool([found, "version", "--format", "json"], Path.cwd(),
                                 60, encoding="utf-8")
    if error is None and process.returncode == 0:
        data = _first_json(process.stdout or "")
        if isinstance(data, dict):
            info.version = data.get("Version")
            db = data.get("VulnerabilityDB") or {}
            info.database_updated = db.get("UpdatedAt")
            info.first_run = not db
    return info


def _trivy_command(info, reference, remote, out_path, options) -> tuple:
    argv = [*info.command.argv, "image", "--format", "json", "--output", str(out_path),
            "--scanners", "vuln", "--image-src", "remote" if remote else "docker"]
    if options.offline:
        argv += ["--offline-scan", "--skip-db-update"]
    return argv + [reference], None


def _detect_grype(docker, options) -> ScannerInfo | None:
    found = shutil.which("grype")
    if not found:
        return None
    info = ScannerInfo("grype", "Grype", ToolCommand([found], found, "path"))
    process, error, _ = run_tool([found, "version", "-o", "json"], Path.cwd(), 60,
                                 encoding="utf-8")
    if error is None and process.returncode == 0:
        data = _first_json(process.stdout or "")
        if isinstance(data, dict):
            info.version = data.get("version")
    return info


def _grype_command(info, reference, remote, out_path, options) -> tuple:
    source = ("registry:" if remote else "docker:") + reference
    env = None
    if options.offline:
        env = {"GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false"}
    return [*info.command.argv, source, "-o", "json", "--file", str(out_path)], env


def _detect_scout(docker, options) -> ScannerInfo | None:
    if docker is None:
        return None
    process, error, _ = run_docker(docker, ["scout", "version"], timeout=60)
    if error is not None or process.returncode != 0:
        return None
    text = (process.stdout or "") + (process.stderr or "")
    match = re.search(r"version:\s*v?(\d[\w.\-]*)", text)
    return ScannerInfo("scout", "Docker Scout", docker,
                       version=match.group(1) if match else None)


def _scout_command(info, reference, remote, out_path, options) -> tuple:
    target = f"registry://{reference}" if remote else reference
    return [*info.command.argv, "scout", "cves", target, "--format", "sarif",
            "--output", str(out_path)], None


SCANNERS = [
    ScannerProfile(
        id="trivy", display_name="Trivy", tool_id="trivy",
        detect=_detect_trivy, command=_trivy_command, parse=parse_trivy_json,
        supports_offline=True, supports_remote=True,
        data_note="Trivy matches locally against a downloaded database; "
                  "no image content leaves this machine."),
    ScannerProfile(
        id="grype", display_name="Grype", tool_id="grype",
        detect=_detect_grype, command=_grype_command, parse=parse_grype_json,
        supports_offline=True, supports_remote=True,
        data_note="Grype matches locally against a downloaded database; "
                  "no image content leaves this machine."),
    ScannerProfile(
        id="scout", display_name="Docker Scout", tool_id="docker-scout",
        detect=_detect_scout, command=_scout_command, parse=parse_scout_sarif,
        supports_offline=False, supports_remote=True, needs_engine=True,
        data_note="Docker Scout sends each image's package inventory (SBOM) to "
                  "Docker's service for matching."),
]
SCANNERS_BY_ID = {profile.id: profile for profile in SCANNERS}
SCANNER_NAMES = ("auto", *SCANNERS_BY_ID)


def _scanner_missing(tool_id: str, rerun: str, image_count: int) -> MissingTool:
    return MissingTool(
        tool_id=tool_id, command=TOOLS[tool_id].command, resolver="containers",
        project="", required_for=f"scanning the {image_count} container images",
        fallback="the dependency manifest scan only", next_step=None)


def recommended_scanner_tool() -> str:
    """The first scanner, in auto order, with a verified install command here."""
    for profile in SCANNERS:
        if install_advice(profile.tool_id).command:
            return profile.tool_id
    return SCANNERS[0].tool_id


def select_scanner(docker: ToolCommand | None, options: ContainerOptions,
                   creport: ContainerReport) -> tuple:
    """(profile, info) or (None, None) with the reason recorded in creport."""
    if options.scanner != "auto":
        profile = SCANNERS_BY_ID[options.scanner]
        if options.offline and not profile.supports_offline:
            creport.scanner_error = (f"{profile.display_name} needs the network and "
                                     "is not available with --offline")
            return None, None
        info = profile.detect(docker, options)
        if info is None:
            tool_id = profile.tool_id
            if profile.id == "scout" and docker is None:
                tool_id = "docker"
            creport.missing_tool = _scanner_missing(tool_id, options.rerun_hint,
                                                    creport.targets_found)
            return None, None
        return profile, info
    unavailable = []
    for profile in SCANNERS:
        if options.offline and not profile.supports_offline:
            unavailable.append(f"{profile.display_name} (needs the network)")
            continue
        info = profile.detect(docker, options)
        if info is not None:
            if unavailable:
                creport.warnings.append("unavailable with --offline: " + ", ".join(unavailable))
            return profile, info
    creport.missing_tool = _scanner_missing(recommended_scanner_tool(),
                                            options.rerun_hint, creport.targets_found)
    if unavailable:
        creport.warnings.append("unavailable with --offline: " + ", ".join(unavailable))
    return None, None


_SCOUT_AUTH = re.compile(r"(?i)(not logged in|log ?in|authenticat|unauthori[sz]ed|"
                         r"sign in|docker login)")
_NOT_FOUND = re.compile(r"(?i)(not found|no such image|manifest unknown|does not exist)")


def run_scanner(profile: ScannerProfile, info: ScannerInfo, result: ImageResult,
                options: ContainerOptions) -> None:
    """Scan one image into ``result``.  Temporary files are always removed."""
    reference = result.target.reference
    tmpdir = Path(tempfile.mkdtemp(prefix="checkdeps-image-"))
    out_path = tmpdir / "report.json"
    try:
        argv, env = profile.command(info, reference, result.remote, out_path, options)
        result.command = redact_secrets(" ".join(str(a) for a in argv))
        if profile.needs_engine and not docker_command_allowed(
                argv[len(info.command.argv):]):
            raise ContainerCommandRefused(result.command)
        process, error, reason = run_tool(argv, Path.cwd(), options.image_timeout,
                                          environment=env, encoding="utf-8")
        if error == ToolErrorKind.TIMEOUT:
            result.status, result.reason, result.error_kind = (
                ImageStatus.TIMEOUT, f"no result within {options.image_timeout}s", error)
            return
        if error is not None:
            result.status, result.reason, result.error_kind = (
                ImageStatus.SCANNER_FAILED, reason, error)
            return
        output = redact_secrets((process.stdout or "") + (process.stderr or ""))
        result.output = output
        if process.returncode != 0 or not out_path.is_file():
            result.status = ImageStatus.SCANNER_FAILED
            result.error_kind = ToolErrorKind.TOOL_EXECUTION_FAILED
            if profile.id == "scout" and _SCOUT_AUTH.search(output) and not _NOT_FOUND.search(output):
                result.reason = "Docker Scout needs you to be signed in"
                result.advice = "docker login"
            elif _NOT_FOUND.search(output):
                result.status = ImageStatus.NOT_LOCAL
                result.reason = "image not found"
            else:
                result.reason = _first_error_line(
                    output, f"{profile.display_name} exited with {process.returncode}")
            return
        raw = out_path.read_bytes()
        try:
            findings = profile.parse(raw, reference, result.notes)
        except ScannerOutputError as exc:
            result.status, result.reason, result.error_kind = (
                ImageStatus.SCANNER_FAILED, str(exc), ToolErrorKind.OUTPUT_INVALID)
            return
        if profile.id == "grype" and not info.database_updated:
            info.database_updated = grype_database_built(raw)
        result.findings = dedupe_image_findings(findings)
        result.status = ImageStatus.SCANNED
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def scout_sbom_index(info: ScannerInfo, result: ImageResult,
                     options: ContainerOptions) -> SbomIndex | None:
    tmpdir = Path(tempfile.mkdtemp(prefix="checkdeps-sbom-"))
    out_path = tmpdir / "sbom.json"
    target = (f"registry://{result.target.reference}" if result.remote
              else result.target.reference)
    try:
        process, error, reason = run_docker(
            info.command, ["scout", "sbom", "--format", "json", "--output",
                           str(out_path), target], timeout=options.image_timeout)
        if error is not None or process.returncode != 0 or not out_path.is_file():
            result.notes.append("SBOM unavailable; overwritten files not detected")
            return None
        return index_scout_sbom(out_path.read_bytes())
    except ScannerOutputError as exc:
        result.notes.append(f"SBOM unreadable ({exc}); overwritten files not detected")
        return None
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Image result cache
# ---------------------------------------------------------------------------


def image_cache_key(info: ScannerInfo, result: ImageResult,
                    options: ContainerOptions) -> str | None:
    """Keyed by image ID or digest -- never by tag -- so rebuilds rescan."""
    identity = result.local.id if result.local else None
    if not identity:
        return None
    settings = json.dumps({"offline": options.offline, "remote": result.remote},
                          sort_keys=True)
    digest = hashlib.sha256(settings.encode("utf-8")).hexdigest()[:12]
    return f"image::{info.id}::{info.version}::{identity}::{digest}"


def _finding_to_cache(finding: ImageFinding) -> dict:
    return {k: v for k, v in asdict(finding).items()
            if k not in ("origin", "from_base_image", "also_in_manifest_scan")}


def _finding_from_cache(entry: dict) -> ImageFinding:
    known = {f.name for f in fields(ImageFinding)}
    return ImageFinding(**{k: v for k, v in entry.items() if k in known})


# ---------------------------------------------------------------------------
# Remediation hints
# ---------------------------------------------------------------------------


def _parse_timestamp(value: str):
    if not value:
        return None
    text = re.sub(r"(\.\d{6})\d+", r"\1", value.strip()).replace("Z", "+00:00")
    try:
        from datetime import datetime
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def describe_age(created: str) -> str | None:
    stamp = _parse_timestamp(created)
    if stamp is None:
        return None
    from datetime import datetime, timezone
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    days = (datetime.now(timezone.utc) - stamp).days
    if days < 1:
        return "less than a day old"
    if days < 14:
        return f"{days} {_plural(days, 'day')} old"
    if days < 60:
        return f"{days // 7} weeks old"
    if days < 730:
        return f"{days // 30} months old"
    return f"{days // 365} years old"


def is_pinned_by_digest(reference: str) -> bool:
    return "@sha256:" in reference


def split_reference(reference: str) -> tuple:
    """(repository, tag) -- tag is None for digests or untagged references."""
    if "@" in reference:
        return reference.split("@", 1)[0], None
    last = reference.rsplit("/", 1)[-1]
    if ":" in last:
        repo, _, tag = reference.rpartition(":")
        return repo, tag
    return reference, None


def remote_manifest(docker: ToolCommand, reference: str) -> tuple:
    """``docker buildx imagetools inspect`` manifest: (data, error_kind, message)."""
    process, error, reason = run_docker(
        docker, ["buildx", "imagetools", "inspect", reference,
                 "--format", "{{json .Manifest}}"], timeout=DOCKER_QUERY_TIMEOUT)
    if error is not None:
        return None, "error", reason
    text = (process.stdout or "") + (process.stderr or "")
    if process.returncode != 0:
        if re.search(r"(?i)toomanyrequests|rate limit|\b429\b", text):
            return None, "rate_limited", "rate limited"
        if _NOT_FOUND.search(text):
            return None, "missing", "not found"
        return None, "error", _first_error_line(redact_secrets(text), "inspect failed")
    data = _first_json(process.stdout or "")
    if not isinstance(data, dict):
        return None, "error", "unexpected manifest output"
    return data, None, None


def check_freshness(docker: ToolCommand, result: ImageResult) -> None:
    target, local = result.target, result.local
    if local is None or target.role == ImageRole.BUILT:
        return
    if is_pinned_by_digest(target.reference):
        result.hints["freshness"] = {"status": "pinned",
                                     "message": "pinned by digest"}
        return
    manifest, kind, message = remote_manifest(docker, target.reference)
    if manifest is None:
        result.hints["freshness"] = {"status": "unknown", "message": message}
        return
    remote = {manifest.get("digest")}
    for entry in manifest.get("manifests") or []:
        platform = entry.get("platform") or {}
        if ((not platform.get("architecture") or platform.get("architecture") == local.architecture)
                and (not platform.get("os") or platform.get("os") == local.os)):
            remote.add(entry.get("digest"))
    remote.discard(None)
    local_digests = {d.split("@", 1)[1] for d in local.repo_digests if "@" in d}
    if local.id.startswith("sha256:"):
        local_digests.add(local.id)
    age = describe_age(local.created)
    if local_digests & remote:
        result.hints["freshness"] = {"status": "up_to_date", "local_created": local.created,
                                     "remote_digest": manifest.get("digest")}
        return
    result.hints["freshness"] = {
        "status": "newer_published", "local_created": local.created,
        "local_digests": sorted(local_digests), "remote_digest": manifest.get("digest"),
        "message": (f"A newer image is published for {target.reference}"
                    + (f" (local: {age})" if age else "")
                    + f". docker pull {target.reference} and rescan."),
    }


def check_running_container(docker: ToolCommand, result: ImageResult) -> None:
    target, local = result.target, result.local
    if not target.container_name or local is None:
        return
    process, error, _ = run_docker(docker, ["inspect", "--type", "container",
                                            target.container_name])
    if error is not None or process.returncode != 0:
        return
    try:
        image_id = json.loads(process.stdout)[0].get("Image")
    except (ValueError, IndexError, AttributeError, TypeError):
        return
    if image_id and image_id != local.id:
        result.hints["running_container_outdated"] = True
        service = target.service or target.container_name
        result.hints["running_container_message"] = (
            f"Container {target.container_name} runs an older image than the local "
            f"tag; recreate it (docker compose up -d {service}).")


# Product lines for endoflife.date.  Unmapped images are skipped silently.
EOL_PRODUCTS = {
    "node": "nodejs", "postgres": "postgresql", "postgis/postgis": "postgresql",
    "rabbitmq": "rabbitmq", "python": "python", "nginx": "nginx",
    "eclipse-temurin": "eclipse-temurin", "quay.io/keycloak/keycloak": "keycloak",
    "keycloak/keycloak": "keycloak", "golang": "go", "redis": "redis",
    "mysql": "mysql", "mariadb": "mariadb", "mongo": "mongodb",
    "debian": "debian", "ubuntu": "ubuntu", "alpine": "alpine",
    "php": "php", "ruby": "ruby", "httpd": "apache-http-server",
}
EOL_CODENAMES = {
    "stretch": ("debian", "9"), "buster": ("debian", "10"),
    "bullseye": ("debian", "11"), "bookworm": ("debian", "12"),
    "trixie": ("debian", "13"), "bionic": ("ubuntu", "18.04"),
    "focal": ("ubuntu", "20.04"), "jammy": ("ubuntu", "22.04"),
    "noble": ("ubuntu", "24.04"),
}
EOL_URL = "https://endoflife.date/api/{}.json"


def _repository_name(repository: str) -> str:
    for prefix in ("docker.io/library/", "docker.io/", "index.docker.io/library/",
                   "library/"):
        if repository.startswith(prefix):
            return repository[len(prefix):]
    return repository


def eol_candidates(reference: str) -> list:
    """[(product, [cycle candidates, most specific first])] for one image."""
    repository, tag = split_reference(reference)
    if not tag:
        return []
    name = _repository_name(repository)
    product = EOL_PRODUCTS.get(name) or EOL_PRODUCTS.get(name.rsplit("/", 1)[-1])
    out = []
    match = re.match(r"^v?(\d+(?:\.\d+)*)", tag)
    if product and match:
        parts = match.group(1).split(".")
        out.append((product, [".".join(parts[:n]) for n in range(min(len(parts), 2), 0, -1)]))
    for word in re.split(r"[-_]", tag):
        if word in EOL_CODENAMES:
            distro, cycle = EOL_CODENAMES[word]
            out.append((distro, [cycle]))
        alpine = re.match(r"^alpine(\d+\.\d+)", word)
        if alpine:
            out.append(("alpine", [alpine.group(1)]))
    return out


def _cached_json(cache: dict, key: str, fetch) -> tuple:
    entry = cache.get(key)
    if entry and entry.get("expires", 0) > time.time():
        return entry.get("data"), False
    data = fetch()
    if data is not None:
        cache[key] = {"expires": time.time() + CACHE_TTL, "data": data}
        return data, True
    return None, False


def check_eol(result: ImageResult, cache: dict, options: ContainerOptions) -> bool:
    """Fill hints.eol; returns True when the cache changed."""
    reference = result.target.built_from or result.target.reference
    candidates = eol_candidates(reference)
    if not candidates:
        return False
    from datetime import date
    dirty = False
    reports = []
    for product, cycles in candidates:
        def fetch(product=product):
            if options.offline:
                return None
            try:
                response = requests.get(EOL_URL.format(product), timeout=15)
                return response.json() if response.status_code == 200 else None
            except (requests.RequestException, ValueError):
                return None
        data, changed = _cached_json(cache, f"eol::{product}", fetch)
        dirty |= changed
        if not isinstance(data, list):
            continue
        by_cycle = {str(entry.get("cycle")): entry for entry in data if isinstance(entry, dict)}
        entry = next((by_cycle[c] for c in cycles if c in by_cycle), None)
        if entry is None:
            continue
        eol = entry.get("eol")
        reached = False
        if eol is True:
            reached = True
        elif isinstance(eol, str):
            try:
                reached = date.fromisoformat(eol) <= date.today()
            except ValueError:
                reached = False
        reports.append({"image": reference, "product": product,
                        "cycle": str(entry.get("cycle")), "eol": eol,
                        "reached": reached})
    result.hints["eol"] = reports or None
    return dirty


@dataclass
class TagTrack:
    version: list            # numeric components
    variant: str | None

    def tag(self, version: list | None = None, variant: str | None = "__same__") -> str:
        parts = ".".join(str(p) for p in (version if version is not None else self.version))
        variant = self.variant if variant == "__same__" else variant
        return parts + (f"-{variant}" if variant else "")


FLOATING_TAG = "floating tag -- pin a version to make scans reproducible"
# Slimmer or newer-distro siblings of a variant, from a maintained list.
SLIM_SIBLINGS = {
    "alpine": "alpine-slim",
    "bookworm": "slim-bookworm",
    "slim-bookworm": "slim-trixie",
    "bullseye": "slim-bullseye",
    "slim-bullseye": "slim-bookworm",
    "trixie": "slim-trixie",
    "jdk": "jre",
    "jdk-jammy": "jre-jammy",
    "jdk-noble": "jre-noble",
}


def parse_tag_track(tag: str | None) -> TagTrack | None:
    """``1.27-alpine`` -> ([1, 27], "alpine"); floating tags -> None."""
    if not tag:
        return None
    match = re.match(r"^v?(\d+(?:\.\d+)*)(?:-(.+))?$", tag)
    if not match:
        return None
    return TagTrack([int(p) for p in match.group(1).split(".")], match.group(2))


def is_floating_tag(tag: str | None) -> bool:
    return tag is None or not re.search(r"\d", tag)


def suggest_tags(docker: ToolCommand, reference: str, cache: dict) -> tuple:
    """
    Probe a small set of newer tags in the same track.

    Returns (candidates, note, cache_dirty).  Each candidate is a dict with
    ``reference`` and ``kind`` (same-variant | slimmer-variant | major).
    Probes are sequential and capped, and stop at the first rate limit.
    """
    repository, tag = split_reference(reference)
    if is_pinned_by_digest(reference):
        return [], "pinned by digest", False
    if is_floating_tag(tag):
        return [], FLOATING_TAG, False
    track = parse_tag_track(tag)
    if track is None:
        return [], "tag is not a version track", False

    probes = {"count": 0, "stopped": None}
    dirty = False

    def exists(candidate_tag: str):
        nonlocal dirty
        if probes["stopped"]:
            return None
        ref = f"{repository}:{candidate_tag}"
        key = f"tag::{ref}"
        entry = cache.get(key)
        if entry and entry.get("expires", 0) > time.time():
            return entry.get("data")
        if probes["count"] >= TAG_PROBE_LIMIT:
            probes["stopped"] = f"probe limit ({TAG_PROBE_LIMIT}) reached"
            return None
        probes["count"] += 1
        _, kind, message = remote_manifest(docker, ref)
        if kind == "rate_limited":
            probes["stopped"] = "rate limited"
            return None
        if kind == "error":
            probes["stopped"] = message
            return None
        found = kind is None
        cache[key] = {"expires": time.time() + CACHE_TTL, "data": found}
        dirty = True
        return found

    candidates = []
    newest = track.version
    if len(track.version) >= 2:
        major, minor = track.version[0], track.version[1]
        misses = 0
        step = 1
        while misses < 2 and not probes["stopped"]:
            version = [major, minor + step]
            found = exists(track.tag(version))
            if found is None:
                break
            if found:
                misses = 0
                newest = version
                candidates.append({"reference": f"{repository}:{track.tag(version)}",
                                   "kind": "same-variant"})
            else:
                misses += 1
            step += 1
    sibling = SLIM_SIBLINGS.get(track.variant or "")
    if sibling:
        for version in ([newest, track.version] if newest != track.version else [track.version]):
            candidate_tag = track.tag(version, sibling)
            if exists(candidate_tag):
                candidates.append({"reference": f"{repository}:{candidate_tag}",
                                   "kind": "slimmer-variant"})
                break
    # Higher majors are listed, never proposed as drop-in replacements.
    for bump in (1, 2):
        if probes["stopped"]:
            break
        major = track.version[0] + bump
        shapes = ([track.tag([major, 0]), track.tag([major])]
                  if len(track.version) >= 2 else [track.tag([major])])
        hit = next((shape for shape in shapes if exists(shape)), None)
        if hit is None:
            break
        candidates.append({"reference": f"{repository}:{hit}", "kind": "major"})
    return candidates, probes["stopped"], dirty


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def _plan(discovery: DiscoveryResult, options: ContainerOptions,
          creport: ContainerReport) -> list:
    """The targets to scan, in a stable order; the rest go to ``unscanned``."""
    planned = []
    for target in discovery.targets:
        if (target.role == ImageRole.BUILD_STAGE and target.origin != "explicit"
                and target.reference in discovery.covered_bases):
            continue      # also the shipped base: its built image covers it
        if target.role == ImageRole.BUILD_STAGE and target.origin != "explicit" \
                and not options.include_build_stages:
            creport.unscanned.append({
                "reference": target.reference, "role": target.role,
                "source_file": target.source_file,
                "reason": "build-only base (use --include-build-stages)"})
            continue
        planned.append(target)
    for target in discovery.targets.unresolved:
        creport.unscanned.append({
            "reference": target.reference, "role": target.role,
            "source_file": target.source_file,
            "reason": f"unresolved image reference: {target.unresolved}"})
    order = {"compose": 0, "dockerfile": 1, "explicit": 2}
    planned.sort(key=lambda t: (order.get(t.origin, 3), _ROLE_RANK[t.role], t.reference))
    return planned


def _scan_one(result: ImageResult, docker, profile, info, options,
              cache: dict, engine_ok: bool) -> bool:
    """Scan one target; returns True when the cache changed."""
    target = result.target
    if engine_ok:
        result.local = inspect_local_image(docker, target.reference)
        if result.local is None and options.pull_images and target.role != ImageRole.BUILT:
            process, error, _ = run_docker(docker, ["pull", target.reference],
                                           timeout=options.image_timeout, allow_pull=True)
            if error is None and process.returncode == 0:
                result.notes.append(f"pulled {target.reference} (--pull-images)")
                result.local = inspect_local_image(docker, target.reference)
    if result.local is None:
        if target.role == ImageRole.BUILT:
            result.status = ImageStatus.NOT_BUILT
            result.reason = "image has not been built"
            result.advice = (f"docker compose build {target.service}" if target.service
                             else "build the image")
            return False
        if not engine_ok and profile.needs_engine:
            result.status = ImageStatus.SKIPPED
            result.reason = "Docker engine not running"
            return False
        if profile.supports_remote and not options.offline:
            result.remote = True
        else:
            result.status = ImageStatus.NOT_LOCAL
            result.reason = "not available locally"
            result.advice = f"docker pull {target.reference} (or --pull-images)"
            return False

    if target.built_from and engine_ok:
        base = inspect_local_image(docker, target.built_from)
        if base is not None:
            result.base_layers = base.layers

    key = image_cache_key(info, result, options)
    entry = cache.get(key) if key else None
    if entry and entry.get("expires", 0) > time.time():
        result.findings = [_finding_from_cache(f) for f in entry.get("findings", [])]
        result.notes.extend(entry.get("notes", []))
        result.status = ImageStatus.SCANNED
        result.cached = True
        return False

    run_scanner(profile, info, result, options)
    if result.status != ImageStatus.SCANNED:
        return False
    if profile.id == "scout":
        index = scout_sbom_index(info, result, options)
        if index is not None:
            apply_sbom_index(result.findings, index)
    elif result.local is not None:
        apply_layer_shadowing(result.findings, result.local.layers)
    if key:
        cache[key] = {"expires": time.time() + CACHE_TTL,
                      "findings": [_finding_to_cache(f) for f in result.findings],
                      "notes": list(result.notes)}
        return True
    return False


def scan_candidate(docker, profile, info, reference, options) -> dict:
    """Scan one tag candidate for comparison: counts, or why there are none."""
    target = ImageTarget(reference=reference, origin="candidate", source_file="")
    result = ImageResult(target)
    local = inspect_local_image(docker, reference) if docker else None
    if local is None:
        if options.pull_images and docker is not None:
            process, error, _ = run_docker(docker, ["pull", reference],
                                           timeout=options.image_timeout, allow_pull=True)
            if error is None and process.returncode == 0:
                local = inspect_local_image(docker, reference)
        if local is None:
            if not profile.supports_remote or options.offline:
                return {"scanned": False, "note": "not available locally"}
            result.remote = True
    result.local = local
    run_scanner(profile, info, result, options)
    if result.status != ImageStatus.SCANNED:
        return {"scanned": False, "note": result.reason}
    counts = severity_counts([f for f in result.findings if not f.shadowed])
    return {"scanned": True, "counts": counts}


def scan_containers(paths: list, options: ContainerOptions,
                    report: "ParseReport | None" = None,
                    quiet: bool = False) -> ContainerReport:
    """Discover, scan and explain the images a project builds and runs."""
    creport = ContainerReport()
    docker = find_docker()
    discovery = discover_images(paths, options, docker)
    creport.discovery = discovery.lines
    creport.warnings.extend(discovery.warnings)
    planned = _plan(discovery, options, creport)
    creport.targets_found = len(planned)
    if not planned:
        return creport

    engine_ok = False
    if docker is None:
        creport.engine_error = "Docker is not installed, so local images cannot be read"
    else:
        engine_ok, _, reason = engine_status(docker)
        if not engine_ok:
            creport.engine_error = reason

    profile, info = select_scanner(docker, options, creport)
    creport.images = [ImageResult(target) for target in planned]
    if profile is None:
        for result in creport.images:
            result.status = ImageStatus.SKIPPED
            result.reason = "no container scanner available"
        return creport
    creport.scanner = info
    if profile.needs_engine and not engine_ok:
        for result in creport.images:
            result.status = ImageStatus.SKIPPED
            result.reason = creport.engine_error or "Docker engine not running"
        return creport
    if info.first_run and not quiet:
        console.print("  [dim]Trivy is downloading its vulnerability database "
                      "(first run)...[/dim]")

    cache = _load_cache()
    dirty = False
    fatal: ImageResult | None = None
    interactive = not quiet and console.is_terminal
    queue = list(creport.images)
    # A built image that does not exist means its base is scanned instead.
    index = 0
    while index < len(queue):
        result = queue[index]
        index += 1
        if fatal is not None:
            result.status, result.reason, result.advice = (
                fatal.status, fatal.reason, fatal.advice)
            continue
        label = f"scanning {index}/{len(queue)} {result.target.reference}..."
        try:
            if interactive:
                with console.status(f"[dim]{label}[/dim]"):
                    dirty |= _scan_one(result, docker, profile, info, options,
                                       cache, engine_ok)
            else:
                dirty |= _scan_one(result, docker, profile, info, options,
                                   cache, engine_ok)
        except ContainerCommandRefused as exc:
            result.status, result.reason = ImageStatus.SKIPPED, str(exc)
        if result.advice == "docker login":
            fatal = result
        if (result.status == ImageStatus.NOT_BUILT and result.target.built_from
                and result.target.built_from not in discovery.targets.by_reference
                and result.target.built_from in discovery.covered_bases):
            base = ImageTarget(reference=result.target.built_from, origin="dockerfile",
                               source_file=result.target.source_file,
                               role=ImageRole.BASE)
            base.also_named_by.append(f"base of unbuilt {result.target.reference}")
            discovery.targets.add(base)
            extra = ImageResult(base)
            queue.append(extra)
            creport.images.append(extra)

    for result in creport.images:
        if result.status == ImageStatus.SCANNED:
            postprocess_findings(result, report)

    if docker is not None and engine_ok:
        for result in creport.images:
            if options.check_freshness and result.local is not None:
                check_freshness(docker, result)
                check_running_container(docker, result)
            if options.check_eol:
                dirty |= check_eol(result, cache, options)
            if options.suggest_tags and result.status == ImageStatus.SCANNED:
                reference = result.target.built_from if result.target.role == ImageRole.BUILT \
                    else result.target.reference
                if not reference:
                    continue
                candidates, note, changed = suggest_tags(docker, reference, cache)
                dirty |= changed
                for candidate in candidates:
                    if candidate["kind"] != "major" or options.suggest_tags == "major":
                        candidate.update(scan_candidate(docker, profile, info,
                                                        candidate["reference"], options))
                    else:
                        candidate.update({"scanned": False,
                                          "note": "major upgrade -- check migration notes"})
                result.hints["tag_candidates"] = candidates
                result.hints["tag_base"] = reference
                if note:
                    result.hints["tag_note"] = note
    elif options.check_eol:
        for result in creport.images:
            dirty |= check_eol(result, cache, options)

    if dirty:
        _save_cache(cache)
    return creport


# ---------------------------------------------------------------------------
# Output renderers
# ---------------------------------------------------------------------------


def severity_text(sev: str) -> Text:
    return Text(sev, style=SEVERITY_COLORS.get(sev, "dim"))


def _filter_by_severity(vulns: list, min_order: int) -> list:
    return [v for v in vulns if SEVERITY_ORDER.get(v.severity, 4) <= min_order]


def _print_unresolved(report: ParseReport) -> None:
    unresolved = report.unresolved
    if not unresolved:
        return
    table = Table(
        title="\n[bold yellow]Unresolved versions -- matching indeterminate[/bold yellow]",
        box=box.ROUNDED,
        expand=True,
    )
    table.add_column("Package", style="bold", no_wrap=True)
    table.add_column("Ecosystem", no_wrap=True)
    table.add_column("Declared constraint")
    table.add_column("Source", no_wrap=True)
    for dep in unresolved:
        table.add_row(
            dep.display_name,
            dep.ecosystem,
            dep.specifier if dep.specifier else (dep.direct_url or "(none)"),
            dep.location,
        )
    console.print(table)
    console.print(
        "[dim]No exact version is known for these packages, so no advisory "
        "range can be evaluated. Pin them, supply a lockfile, or rerun with "
        "--resolve-from-env.[/dim]"
    )
    if any(dep.resolver is None for dep in unresolved):
        console.print(
            "[dim]These came from static manifest analysis. Letting the "
            "project's own tooling resolve it -- the default, when that "
            "tooling is installed -- supplies the versions it selects.[/dim]"
        )


def missing_tool_lines(missing: MissingTool, rerun: str = "checkdeps .",
                       platform: str | None = None,
                       os_release_path: str = OS_RELEASE_PATH) -> list:
    """
    The help text for a tool checkdeps could not use.

    Plain lines, no console: resolvers produce the fact, this produces the
    words, and tests can read them without a terminal.  Everything the user
    needs is here -- what is missing, why it mattered, what platform they are
    on, the one command that installs it, and what checkdeps did instead.
    """
    tool = missing.tool
    advice = install_advice(tool.id, platform, os_release_path)
    lines = []

    if missing.kind == ToolErrorKind.TOOL_VERSION_TOO_OLD:
        found = missing.found_version or "the installed version"
        lines.append(
            f"{tool.display_name} {found} is older than the "
            f"{missing.required_version} this resolver needs."
        )
    else:
        lines.append(f"{tool.display_name} is not installed.")
    lines.append("")
    lines.append(f"checkdeps uses {tool.display_name} ({tool.command}) to "
                 f"{tool.purpose}.")
    lines.append("")

    platform_name = describe_platform(advice.platform, os_release_path)
    if advice.package_manager is not None:
        lines.append(f"{platform_name} detected, "
                     f"{advice.package_manager.display_name} detected.")
    else:
        lines.append(f"{platform_name} detected, but no supported package "
                     "manager was found.")
    lines.append("")

    verb = "Upgrade" if missing.kind == ToolErrorKind.TOOL_VERSION_TOO_OLD \
        else "Install"
    if advice.command:
        lines.append(f"{verb} {tool.display_name}:")
        lines.append(f"  {advice.command}")
    else:
        # Nothing confident to offer: the official instructions beat a guess.
        lines.append(f"{verb} {tool.display_name} with your preferred package "
                     "manager, or follow:")
        lines.append(f"  {advice.homepage}")
    lines.append("")

    if missing.next_step:
        lines.append("Then run, in the project:")
        lines.append(f"  {missing.next_step}")
        lines.append("")

    lines.append("Then rerun:")
    lines.append(f"  {rerun}")
    lines.append("")
    lines.append(f"Continuing with {missing.fallback}.")
    lines.append("Some dependency versions may remain indeterminate.")
    return lines


def missing_tool_json(missing: MissingTool, platform: str | None = None,
                      os_release_path: str = OS_RELEASE_PATH) -> dict:
    """The same fact, structured, for --format json and other consumers."""
    advice = install_advice(missing.tool_id, platform, os_release_path)
    return {
        "type": "missing_tool",
        "tool": missing.tool_id,
        "displayName": missing.tool.display_name,
        "command": missing.command,
        "kind": missing.kind,
        "resolver": missing.resolver,
        "project": missing.project,
        "requiredFor": missing.required_for,
        "foundVersion": missing.found_version,
        "requiredVersion": missing.required_version,
        "platform": advice.platform,
        "packageManager": (advice.package_manager.id
                           if advice.package_manager else None),
        "installer": advice.source,
        "installCommand": advice.command,
        "nextStep": missing.next_step,
        "homepage": advice.homepage,
        "fallback": missing.fallback,
        "fallbackUsed": True,
    }


def print_missing_tool(missing: MissingTool, options: "ScanOptions") -> None:
    console.print()
    for line in missing_tool_lines(missing, options.rerun_hint):
        console.print(f"    [yellow]{line}[/yellow]" if line and
                      line.endswith(("installed.", "needs.")) else f"    {line}",
                      highlight=False)


def _plural(count: int, singular: str, plural: str | None = None) -> str:
    return singular if count == 1 else (plural or singular + "s")


def print_scan_record(record: ScanRecord, options: "ScanOptions") -> None:
    """One block per manifest: what it is, how it was read, what came out."""
    console.print()
    console.print(f"  [bold]{record.ecosystem}[/bold]: {record.target}")
    for warning in record.warnings:
        console.print(f"    [yellow]warning[/yellow] {warning}")
    console.print(f"    [dim]resolver:[/dim] {record.resolver}")

    noun = _plural(record.total, "dependency", "dependencies")
    if record.native:
        console.print(
            f"    [cyan]{record.total}[/cyan] resolved {noun} "
            f"[dim]({record.direct} direct, {record.transitive} transitive)[/dim]"
        )
    else:
        line = f"    [cyan]{record.total}[/cyan] declared {noun}"
        if record.indeterminate:
            line += (f", [yellow]{record.indeterminate}[/yellow] "
                     f"{_plural(record.indeterminate, 'version')} indeterminate")
        console.print(line)

    if record.missing_tool is not None:
        print_missing_tool(record.missing_tool, options)
    if options.verbose:
        for line in record.diagnostics:
            console.print(f"    [dim]{redact_secrets(line)}[/dim]", highlight=False)


def print_resolved_dependencies(report: ParseReport) -> None:
    """List what native resolution produced, declared packages first."""
    resolved_deps = [d for d in report.dependencies if d.resolver]
    if not resolved_deps:
        return
    for label, group in (
        ("DIRECT", [d for d in resolved_deps if d.direct]),
        ("TRANSITIVE", [d for d in resolved_deps if not d.direct]),
    ):
        if not group:
            continue
        console.print()
        console.print(f"[bold]{label}[/bold]")
        for dep in sorted(group, key=lambda d: (d.ecosystem, d.name, d.version or "")):
            scope = f" [dim]({dep.scope})[/dim]" if dep.scope else ""
            console.print(f"  {dep.name}:{dep.version}{scope}", highlight=False)
            if dep.introduced_by:
                console.print(f"    [dim]via {dep.introduced_by}[/dim]",
                              highlight=False)
            for extra in dep.also_used_by:
                console.print(f"    [dim]also used by {extra}[/dim]",
                              highlight=False)


def _print_issues(report: ParseReport) -> None:
    if not report.issues:
        return
    errors = [i for i in report.issues if i.severity == "error"]
    warnings = [i for i in report.issues if i.severity != "error"]
    for issue in errors:
        console.print(
            f"[red]error[/red] {issue.location}: {issue.message} "
            f"[dim](vulnerability match: {issue.vulnerability_match})[/dim]"
        )
    for issue in warnings:
        console.print(f"[yellow]warning[/yellow] {issue.location}: {issue.message}")


def print_table_output(report: ParseReport, vuln_map: dict, min_severity: str) -> int:
    min_order = SEVERITY_ORDER.get(min_severity.upper(), 4)
    deps = report.dependencies

    vulnerable = []
    for idx, dep in enumerate(deps):
        vulns = _filter_by_severity(vuln_map.get(idx, []), min_order)
        if vulns:
            vulns.sort(key=lambda v: SEVERITY_ORDER.get(v.severity, 4))
            vulnerable.append((dep, vulns))

    if not vulnerable:
        console.print("\n[bold green]No vulnerabilities found![/bold green]")
    else:
        vulnerable.sort(key=lambda pair: SEVERITY_ORDER.get(pair[1][0].severity, 4))

        table = Table(
            title="\n[bold red]Vulnerabilities Found[/bold red]",
            box=box.ROUNDED,
            show_lines=True,
            expand=True,
        )
        table.add_column("Package", style="bold", no_wrap=True)
        table.add_column("Version", no_wrap=True)
        table.add_column("Next safe version", no_wrap=True, style="green")
        table.add_column("Ecosystem", no_wrap=True)
        table.add_column("File", no_wrap=True, style="dim")
        table.add_column("Severity", no_wrap=True, justify="center")
        table.add_column("CVE / ID", no_wrap=True)
        table.add_column("Summary")
        table.add_column("Published", no_wrap=True)

        for dep, vulns in vulnerable:
            for i, vuln in enumerate(vulns):
                cve_ids = [vuln.vuln_id] + [a for a in vuln.aliases if "CVE-" in a]
                table.add_row(
                    dep.display_name if i == 0 else "",
                    dep.version if i == 0 else "",
                    (vuln.next_safe_version or "Unknown") if i == 0 else "",
                    dep.ecosystem if i == 0 else "",
                    dep.location if i == 0 else "",
                    severity_text(vuln.severity),
                    "\n".join(cve_ids),
                    vuln.summary,
                    vuln.published,
                )

        console.print(table)
        console.print("[dim]Next safe version: earliest advisory fix candidate above the current version with no OSV findings. Unknown means no candidate could be verified; project compatibility is not checked.[/dim]")

    _print_unresolved(report)
    _print_issues(report)

    resolved = sum(1 for d in deps if d.resolved)
    parts = [
        f"[red]{len(vulnerable)}[/red] vulnerable package(s)",
        f"[cyan]{resolved}[/cyan] of [cyan]{len(deps)}[/cyan] dependencies matched",
    ]
    native = [d for d in deps if d.resolver]
    if native:
        direct = sum(1 for d in native if d.direct)
        parts.append(
            f"[cyan]{direct}[/cyan] direct + [cyan]{len(native) - direct}[/cyan] "
            "transitive natively resolved"
        )
    if report.unresolved:
        parts.append(f"[yellow]{len(report.unresolved)}[/yellow] indeterminate")
    if report.inactive:
        parts.append(f"[dim]{len(report.inactive)} skipped by marker[/dim]")
    if report.errors:
        parts.append(f"[red]{len(report.errors)}[/red] parse error(s)")
    console.print("\n[bold]Summary:[/bold] " + ", ".join(parts) + ".")
    return len(vulnerable)


def print_list_output(report: ParseReport, vuln_map: dict,
                      min_severity: str = "LOW") -> int:
    """Print findings and unresolved/skipped dependencies as an untruncated list."""
    min_order = SEVERITY_ORDER.get(min_severity.upper(), 4)
    count = 0
    for idx, dep in enumerate([*report.dependencies, *report.inactive]):
        vulns = (_filter_by_severity(vuln_map.get(idx, []), min_order)
                 if idx < len(report.dependencies) and dep.active and dep.resolved
                 else [])
        vulns = sorted(vulns, key=lambda v: SEVERITY_ORDER.get(v.severity, 4))
        if dep.active and dep.resolved and not vulns:
            continue
        count += bool(vulns)
        print(f"- {dep.display_name} {dep.version or '(unresolved)'} ({dep.ecosystem})")
        print(f"  File: {dep.location}")
        for source in dep.also_used_by:
            print(f"  Also used by: {source}")
        if not dep.active:
            print(f"  Skipped by marker: {dep.marker}")
        elif not dep.resolved:
            print("  Vulnerability match: indeterminate (unresolved version)")
        for vuln in vulns:
            print(f"  - {vuln.severity}: {vuln.vuln_id}")
            if vuln.aliases:
                print(f"    Aliases: {', '.join(vuln.aliases)}")
            print(f"    Summary: {vuln.summary}")
            print(f"    Published: {vuln.published or 'Unknown'}")
            print(f"    Next safe version: {vuln.next_safe_version or 'Unknown'}")
    if not report.dependencies and not report.inactive:
        print("No dependencies found to scan.")
    for issue in report.issues:
        print(f"- {issue.severity}: {issue.location}: {issue.message} "
              f"(vulnerability match: {issue.vulnerability_match})")
    return count


def _dependency_json(dep: Dependency) -> dict:
    return {
        "package": dep.name,
        "extras": list(dep.extras),
        "specifier": dep.specifier,
        "resolved_version": dep.version,
        "resolution": dep.resolution,
        "marker": dep.marker,
        "direct_url": dep.direct_url,
        "ecosystem": dep.ecosystem,
        "source": dep.source_file,
        "sources": dep.sources,
        "line": dep.line,
        "dev": dep.is_dev,
        "active": dep.active,
        "scope": dep.scope,
        "direct": dep.direct,
        "resolver": dep.resolver,
        "introduced_by": dep.introduced_by,
        "type": dep.artifact_type,
        "classifier": dep.classifier,
        "vulnerability_match": dep.vulnerability_match,
    }


def print_json_output(report: ParseReport, vuln_map: dict,
                      min_severity: str = "LOW",
                      containers: dict | None = None) -> int:
    min_order = SEVERITY_ORDER.get(min_severity.upper(), 4)
    deps = report.dependencies

    findings = []
    for idx, dep in enumerate(deps):
        vulns = _filter_by_severity(vuln_map.get(idx, []), min_order)
        if not vulns:
            continue
        record = _dependency_json(dep)
        record["next_safe_version"] = vulns[0].next_safe_version
        record["vulnerabilities"] = [
            {
                "id": v.vuln_id,
                "aliases": v.aliases,
                "severity": v.severity,
                "cvss_score": v.cvss_score,
                "summary": v.summary,
                "published": v.published,
            }
            for v in vulns
        ]
        findings.append(record)

    missing_tools = [
        missing_tool_json(record.missing_tool)
        for record in report.records if record.missing_tool is not None
    ]
    output = {
        "scanned": len(deps),
        "resolution": [
            {
                "ecosystem": record.ecosystem,
                "source": record.target,
                "resolver": record.resolver,
                "native": record.native,
                "dependencies": record.total,
                "direct": record.direct,
                "transitive": record.transitive,
                "indeterminate": record.indeterminate,
                "warnings": record.warnings,
            }
            for record in report.records
        ],
        "missing_tools": missing_tools,
        "findings": findings,
        "unresolved": [_dependency_json(d) for d in report.unresolved],
        "skipped": [_dependency_json(d) for d in report.inactive],
        "errors": [
            {
                "kind": i.kind,
                "severity": i.severity,
                "message": i.message,
                "source": i.source_file,
                "line": i.line,
                "raw": i.raw,
                "vulnerability_match": i.vulnerability_match,
            }
            for i in report.issues
        ],
    }
    if containers is not None:
        output["containers"] = containers
    print(json.dumps(output, indent=2))
    return len(findings)


# ---------------------------------------------------------------------------
# Container image output
# ---------------------------------------------------------------------------


def _scanner_label(info: ScannerInfo | None) -> str:
    if info is None:
        return "none"
    return info.display_name + (f" {info.version}" if info.version else "")


def missing_scanner_lines(creport: ContainerReport, options: ContainerOptions,
                          platform: str | None = None,
                          os_release_path: str = OS_RELEASE_PATH) -> list:
    """Actionable help when no container scanner could run."""
    missing = creport.missing_tool
    tool = missing.tool
    advice = install_advice(tool.id, platform, os_release_path)
    count = creport.targets_found
    lines = []
    if options.scanner == "auto":
        lines.append("no container scanner found")
        lines.append("")
        lines.append("checkdeps uses a container scanner (Trivy, Grype or Docker "
                     "Scout) to find vulnerable OS packages and binaries inside the "
                     f"{count} {_plural(count, 'image')} this project builds and runs.")
    else:
        lines.append(f"{tool.display_name} is not installed.")
        lines.append("")
        lines.append(f"checkdeps uses {tool.display_name} to {tool.purpose}.")
    lines.append("")
    platform_name = describe_platform(advice.platform, os_release_path)
    if advice.package_manager is not None:
        lines.append(f"{platform_name} detected, "
                     f"{advice.package_manager.display_name} detected.")
    else:
        lines.append(f"{platform_name} detected, but no supported package "
                     "manager was found.")
    lines.append("")
    if advice.command:
        lines.append(f"Install {tool.display_name}:")
        lines.append(f"  {advice.command}")
    else:
        lines.append(f"Install {tool.display_name} by following:")
        lines.append(f"  {advice.homepage}")
    lines.append("")
    lines.append("Then rerun:")
    lines.append(f"  {options.rerun_hint}")
    return lines


def _image_notes(result: ImageResult, options: ContainerOptions) -> str:
    notes = []
    if result.status != ImageStatus.SCANNED:
        notes.append(result.reason or result.status.replace("_", " "))
        if result.advice:
            notes.append(result.advice)
        return "; ".join(notes)
    visible = visible_findings(result, options)
    if visible and not any(f.fixable for f in visible):
        notes.append("no fixes published")
    shadowed = [f for f in result.findings if f.shadowed]
    if shadowed and not options.show_shadowed:
        names = sorted({f.display_location.rsplit("/", 1)[-1] for f in shadowed})
        notes.append(f"+{len(shadowed)} shadowed ({', '.join(names[:2])})")
    if result.remote:
        notes.append("scanned from registry")
    freshness = result.hints.get("freshness") or {}
    if freshness.get("status") == "newer_published":
        notes.append("newer image published")
    if result.hints.get("running_container_outdated"):
        notes.append("container runs older image")
    for eol in result.hints.get("eol") or []:
        if eol["reached"]:
            notes.append(f"{eol['product']} {eol['cycle']} EOL")
    return "; ".join(notes)


def _counts_cells(counts: dict) -> list:
    return [str(counts["CRITICAL"]), str(counts["HIGH"]),
            str(counts["MEDIUM"]), str(counts["LOW"])]


def _group_by_package(findings: list) -> list:
    groups: dict = {}
    for finding in findings:
        groups.setdefault((finding.package, finding.installed_version), []).append(finding)
    rows = []
    for (package, version), items in groups.items():
        items.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 4), f.vuln_id))
        rows.append((package, version, items))
    rows.sort(key=lambda row: (SEVERITY_ORDER.get(row[2][0].severity, 4),
                               -len(row[2]), row[0]))
    return rows


def _natural_key(text: str) -> list:
    return [(0, int(part), "") if part.isdigit() else (1, 0, part)
            for part in re.split(r"(\d+)", text) if part]


def _fixed_in(items: list) -> str:
    """Distinct fixed versions, naturally ordered for reading -- not a claim
    about distro version ordering, which is the scanner's business."""
    fixed = sorted({f.fixed_version for f in items if f.fixed_version}, key=_natural_key)
    if not fixed:
        return "no fix"
    text = ", ".join(fixed[:2]) + (" ..." if len(fixed) > 2 else "")
    if any(not f.fixable for f in items):
        text += " (some unfixed)"
    return text


def _finding_breakdown(items: list) -> str:
    counts = severity_counts(items)
    return " ".join(f"{counts[s]}{s[0]}" for s in SEVERITY_ORDER if counts[s])


def print_container_report(creport: ContainerReport, options: ContainerOptions) -> None:
    console.print()
    scanned = sum(1 for r in creport.images if r.status == ImageStatus.SCANNED)
    build_only = sum(1 for u in creport.unscanned if u["role"] == ImageRole.BUILD_STAGE)
    extras = [f"{len(creport.images)} {_plural(len(creport.images), 'image')}"]
    if build_only:
        extras.append(f"{build_only} build-only {_plural(build_only, 'base')} not scanned")
    console.print(f"[bold]Container images[/bold] -- scanner: "
                  f"{_scanner_label(creport.scanner)}  ({', '.join(extras)})",
                  highlight=False)
    if creport.scanner is not None:
        profile = SCANNERS_BY_ID[creport.scanner.id]
        line = profile.data_note
        if creport.scanner.database_updated:
            line += f" Database updated {creport.scanner.database_updated}."
        console.print(f"[dim]{line}[/dim]", highlight=False)
    if options.verbose:
        for line in creport.discovery:
            console.print(f"  [dim]{line}[/dim]", highlight=False)
    for warning in creport.warnings:
        console.print(f"  [yellow]warning[/yellow] {redact_secrets(warning)}", highlight=False)
    if creport.engine_error and (not creport.scanner_ran or options.verbose):
        console.print(f"  [yellow]warning[/yellow] {creport.engine_error}", highlight=False)
    if creport.scanner_error:
        console.print(f"  [yellow]warning[/yellow] {creport.scanner_error}", highlight=False)
    if creport.missing_tool is not None:
        lines = missing_scanner_lines(creport, options)
        console.print(f"  [yellow]warning[/yellow] {lines[0]}", highlight=False)
        for line in lines[1:]:
            console.print(f"  {line}", highlight=False)
    if not creport.images:
        if creport.targets_found == 0 and not creport.unscanned:
            console.print("  [dim]No container images found.[/dim]")
        _print_unscanned(creport)
        return

    table = Table(box=box.ROUNDED, expand=False)
    table.add_column("Image", style="bold", no_wrap=True)
    for name in ("Crit", "High", "Med", "Low"):
        table.add_column(name, justify="right")
    table.add_column("Fixable C/H", justify="right", no_wrap=True)
    table.add_column("Notes", overflow="fold")
    for result in creport.images:
        if result.status == ImageStatus.SCANNED:
            visible = visible_findings(result, options)
            counts = severity_counts(visible)
            fixable = severity_counts([f for f in visible if f.fixable])
            cells = _counts_cells(counts) + [f"{fixable['CRITICAL']}/{fixable['HIGH']}"]
        else:
            cells = ["-"] * 5
        table.add_row(result.target.reference, *cells, _image_notes(result, options))
    console.print(table)
    _print_unscanned(creport)

    for result in creport.images:
        if result.status != ImageStatus.SCANNED:
            if options.verbose and result.output:
                console.print(f"  [dim]{result.target.reference}: {result.command}[/dim]",
                              highlight=False)
                for line in _log_tail(result.output, 15):
                    console.print(f"    [dim]{line}[/dim]", highlight=False)
            continue
        shadowed = [f for f in result.findings if f.shadowed]
        findings = visible_findings(result, options, options.min_severity)
        if not findings and not (shadowed and not options.show_shadowed):
            continue
        console.print()
        console.print(f" [bold]{result.target.reference}[/bold]", highlight=False)
        if options.verbose:
            console.print(f"  [dim]{result.target.describe_source}"
                          + (f", built from {result.target.built_from}"
                             if result.target.built_from else "")
                          + (" (cached result)" if result.cached else "") + "[/dim]",
                          highlight=False)
            for note in result.notes:
                console.print(f"  [dim]{note}[/dim]", highlight=False)
        if findings:
            detail = Table(box=box.SIMPLE, expand=False, pad_edge=False)
            detail.add_column("Package", style="bold", overflow="fold")
            detail.add_column("Installed", overflow="fold")
            detail.add_column("Origin")
            detail.add_column("Findings", justify="right")
            detail.add_column("Worst", justify="center")
            detail.add_column("Fixed in", style="green")
            detail.add_column("Location", style="dim", overflow="fold")
            for package, version, items in _group_by_package(findings):
                location = items[0].display_location
                if any(f.shadowed for f in items):
                    location += " (shadowed)"
                row = [package, version, ORIGIN_SHORT.get(items[0].origin, "?"),
                       _finding_breakdown(items), severity_text(items[0].severity),
                       _fixed_in(items), location]
                detail.add_row(*row)
            console.print(detail)
            if options.verbose:
                for package, version, items in _group_by_package(findings):
                    console.print(f"    [dim]{package} {version}: "
                                  + ", ".join(f"{f.vuln_id} ({f.severity})" for f in items)
                                  + "[/dim]", highlight=False)
        if shadowed and not options.show_shadowed:
            paths = sorted({f.display_location for f in shadowed})
            names = sorted({p.rsplit("/", 1)[-1] for p in paths})
            console.print(
                f"    [dim]{len(shadowed)} {_plural(len(shadowed), 'finding')} in files "
                "overwritten by a later layer (not reachable at runtime)\n"
                f"    -- {', '.join(names[:3])} at {', '.join(paths[:3])}. "
                "Use --show-shadowed to list them.[/dim]", highlight=False)

    _print_hints(creport, options)


def _print_unscanned(creport: ContainerReport) -> None:
    for item in creport.unscanned:
        console.print(f"  [dim]not scanned: {item['reference']} ({item['role']}) -- "
                      f"{item['reason']}[/dim]", highlight=False)


def _print_hints(creport: ContainerReport, options: ContainerOptions) -> None:
    if options.check_freshness:
        lines = []
        for result in creport.images:
            freshness = result.hints.get("freshness") or {}
            if freshness.get("status") == "newer_published":
                lines.append(freshness["message"])
            elif freshness.get("status") == "unknown" and options.verbose:
                lines.append(f"{result.target.reference}: freshness unknown "
                             f"({freshness.get('message')})")
            if result.hints.get("running_container_outdated"):
                lines.append(result.hints["running_container_message"])
        console.print()
        console.print("[bold]Freshness[/bold]")
        for line in lines or ["All local images match their published tags."]:
            console.print(f"  {line}", highlight=False)
    if options.suggest_tags:
        console.print()
        console.print("[bold]Upgrade candidates[/bold] [dim](suggestions only; "
                      "compatibility is not checked)[/dim]")
        shown = False
        for result in creport.images:
            base = result.hints.get("tag_base")
            candidates = result.hints.get("tag_candidates") or []
            note = result.hints.get("tag_note")
            if not base:
                continue
            shown = True
            own = severity_counts(visible_findings(result, options))
            label = base if base == result.target.reference else \
                f"{base} (base of {result.target.reference})"
            console.print(f"  {label:<44} C {own['CRITICAL']:>3}  H {own['HIGH']:>3}",
                          highlight=False)
            for candidate in candidates:
                kind = {"same-variant": "same variant",
                        "slimmer-variant": "slimmer variant; check modules you use",
                        "major": "major upgrade -- check migration notes"}[candidate["kind"]]
                if candidate.get("scanned"):
                    c = candidate["counts"]
                    console.print(f"  -> {candidate['reference']:<42} C {c['CRITICAL']:>3}  "
                                  f"H {c['HIGH']:>3}   ({kind})", highlight=False)
                else:
                    reason = candidate.get("note") or "not scanned"
                    suffix = "" if reason == kind else f"; {reason}"
                    console.print(f"  -> {candidate['reference']:<42}            ({kind}{suffix})",
                                  highlight=False)
            if note:
                console.print(f"    [dim]{note}[/dim]", highlight=False)
        if not shown:
            console.print("  [dim]No candidates checked.[/dim]")
    if options.check_eol:
        console.print()
        console.print("[bold]End of life[/bold]")
        lines = []
        for result in creport.images:
            for eol in result.hints.get("eol") or []:
                if eol["reached"]:
                    when = f" on {eol['eol']}" if isinstance(eol["eol"], str) else ""
                    lines.append(f"{eol['image']} -- {eol['product']} {eol['cycle']} "
                                 f"reached end of life{when}")
        for line in dict.fromkeys(lines or ["No mapped base image has reached end of life."]):
            console.print(f"  {line}", highlight=False)


def print_container_list(creport: ContainerReport, options: ContainerOptions) -> int:
    """One line per image finding and per unscannable image."""
    if creport.missing_tool is not None:
        lines = missing_scanner_lines(creport, options)
        print(f"[containers] warning: {lines[0]}")
    for message in filter(None, [creport.engine_error if not creport.scanner_ran else None,
                                 creport.scanner_error, *creport.warnings]):
        print(f"[containers] warning: {message}")
    count = 0
    for result in creport.images:
        if result.status != ImageStatus.SCANNED:
            reason = result.reason or result.status
            if result.advice:
                reason += f" ({result.advice})"
            print(f"[image-unscanned] {result.target.reference}  {result.status}  {reason}")
            continue
        findings = visible_findings(result, options, options.min_severity)
        findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 4), f.package, f.vuln_id))
        for finding in findings:
            count += 1
            shadow = "  shadowed" if finding.shadowed else ""
            print(f"[image] {result.target.reference}  {finding.package} "
                  f"{finding.installed_version}  {finding.vuln_id}  {finding.severity}  "
                  f"fixed: {finding.fixed_version or 'none'}  "
                  f"{finding.display_location or '-'}  "
                  f"{ORIGIN_SHORT.get(finding.origin, '?')}{shadow}")
    for item in creport.unscanned:
        print(f"[image-unscanned] {item['reference']}  {item['role']}  {item['reason']}")
    return count


def _image_finding_json(finding: ImageFinding) -> dict:
    return {
        "vuln_id": finding.vuln_id, "aliases": finding.aliases,
        "severity": finding.severity, "cvss_score": finding.cvss_score,
        "package": finding.package, "package_type": finding.package_type,
        "purl": finding.purl, "installed_version": finding.installed_version,
        "fixed_version": finding.fixed_version, "fix_state": finding.fix_state,
        "locations": finding.locations, "layer": finding.layer,
        "origin": finding.origin, "from_base_image": finding.from_base_image,
        "shadowed": finding.shadowed,
        "also_in_manifest_scan": finding.also_in_manifest_scan,
        "summary": finding.summary, "published": finding.published,
    }


def container_json(creport: ContainerReport, options: ContainerOptions) -> dict:
    images = []
    advisories: dict = {}
    threshold = SEVERITY_ORDER.get(options.min_severity.upper(), 4)
    for result in creport.images:
        target = result.target
        visible = visible_findings(result, options)
        # JSON always carries shadowed findings, flagged, after the filters.
        listed = [f for f in result.findings
                  if SEVERITY_ORDER.get(f.severity, 4) <= threshold
                  and (f.fixable or not options.fixable_only)]
        for finding in visible:
            if SEVERITY_ORDER.get(finding.severity, 4) <= threshold:
                images_for = advisories.setdefault(finding.vuln_id, [])
                if target.reference not in images_for:
                    images_for.append(target.reference)
        hints = {key: result.hints.get(key) for key in
                 ("freshness", "running_container_outdated", "tag_candidates", "eol")}
        images.append({
            "reference": target.reference, "role": target.role,
            "origin": target.origin, "service": target.service,
            "source_file": target.source_file, "line": target.line,
            "profiles": list(target.profiles), "built_from": target.built_from,
            "also_named_by": target.also_named_by,
            "image_id": result.local.id if result.local else None,
            "repo_digest": (result.local.repo_digests[0]
                            if result.local and result.local.repo_digests else None),
            "created": result.local.created if result.local else None,
            "status": result.status, "reason": result.reason, "advice": result.advice,
            "error_kind": result.error_kind, "remote": result.remote,
            "cached": result.cached,
            "counts": severity_counts(visible),
            "fixable_counts": severity_counts([f for f in visible if f.fixable]),
            "shadowed_count": sum(1 for f in result.findings if f.shadowed),
            "findings": [_image_finding_json(f) for f in listed],
            "hints": hints,
        })
    scanner = None
    if creport.scanner is not None:
        scanner = {"id": creport.scanner.id, "version": creport.scanner.version,
                   "database_updated": creport.scanner.database_updated,
                   "data_note": SCANNERS_BY_ID[creport.scanner.id].data_note}
    return {
        "scanner": scanner,
        "engine_error": creport.engine_error,
        "scanner_error": creport.scanner_error,
        "missing_tool": (missing_tool_json(creport.missing_tool)
                         if creport.missing_tool else None),
        "warnings": creport.warnings,
        "images": images,
        "unscanned": creport.unscanned,
        "advisories": advisories,
    }


def container_vulnerable_count(creport: ContainerReport, options: ContainerOptions) -> int:
    """Non-shadowed (unless --show-shadowed) findings at or above --min-severity."""
    return sum(len(visible_findings(result, options, options.min_severity))
               for result in creport.images if result.status == ImageStatus.SCANNED)


def container_scan_incomplete(creport: ContainerReport) -> bool:
    """For --require-container-scan: no scanner ran, or an image was not scanned."""
    if creport.targets_found and not creport.scanner_ran:
        return True
    return any(result.status not in (ImageStatus.SCANNED, ImageStatus.SKIPPED)
               for result in creport.images)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def build_environment(args) -> dict:
    """Marker overrides describing the environment the scan targets."""
    environment: dict = {}
    if args.python_version:
        environment["python_version"] = args.python_version
        environment["python_full_version"] = args.python_version
    if args.sys_platform:
        environment["sys_platform"] = args.sys_platform
    for item in args.marker_env or []:
        name, sep, value = item.partition("=")
        if not sep:
            console.print(
                f"[red]Error:[/red] --marker-env expects NAME=VALUE, got {item!r}"
            )
            sys.exit(2)
        environment[name.strip()] = value.strip()
    return environment


def main():
    try:
        _version = importlib.metadata.version("checkdeps")
    except importlib.metadata.PackageNotFoundError:
        _version = "unknown"

    parser = argparse.ArgumentParser(
        prog="checkdeps",
        description="Check dependency files against the OSV CVE database.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  checkdeps --version                show version and exit
  checkdeps                          scan current directory
  checkdeps path/to/project          scan a directory
  checkdeps pom.xml package.json     scan specific files
  checkdeps --min-severity HIGH      only show HIGH and CRITICAL
  checkdeps --skip-dev               ignore dev/test dependencies
  checkdeps --format json            machine-readable JSON output
  checkdeps --format list            list every dependency and its findings
  checkdeps --fail-on-vuln           exit 1 if vulnerabilities found (CI)
  checkdeps --python-version 3.11 --sys-platform linux
                                     evaluate markers for that target
  checkdeps --resolve-from-env       use installed versions where unpinned
  checkdeps --verbose                show the resolved dependency graph
  checkdeps --no-native              never run build tooling; parse statically
  checkdeps -r                       recurse into subdirectories
  checkdeps --clear-cache            delete the local cache and exit
  checkdeps --containers             also scan the project's container images
  checkdeps --containers-only --min-severity HIGH --fixable-only
                                     only images, only what can be fixed today
  checkdeps --image nginx:1.30-alpine --scanner trivy
                                     scan one image with Trivy

Each ecosystem is resolved by its own tooling where that is possible: Maven or
Gradle (wrapper first) for Java, the npm/Yarn lockfile or pnpm for JavaScript,
uv/poetry/Pipfile locks for Python, Cargo.lock or cargo for Rust and go list
for Go.  Only read-only dependency-inspection commands are ever run -- never a
build, test, install or package step -- and --no-native turns execution off.
When a tool is missing, checkdeps explains how to install it on this platform
and continues with static manifest analysis.

Container scanning is opt-in.  Images are found in Compose files and
Dockerfiles and scanned with Trivy, Grype or Docker Scout, whichever is
installed (in that order).  Nothing is built, run or pushed, and nothing is
pulled unless --pull-images is given.
        """,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"checkdeps {_version}",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="Files or directories to scan (default: current directory)",
    )
    parser.add_argument(
        "--min-severity",
        default="LOW",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"],
        help="Minimum severity level to report (default: LOW)",
    )
    parser.add_argument(
        "--skip-dev",
        action="store_true",
        help="Skip dev/test dependencies",
    )
    parser.add_argument(
        "--format",
        choices=["table", "json", "list"],
        default="table",
        help="Output format (default: table)",
    )
    parser.add_argument(
        "--fail-on-vuln",
        action="store_true",
        help="Exit with code 1 if vulnerabilities found (useful in CI)",
    )
    parser.add_argument(
        "--fail-on-unresolved",
        action="store_true",
        help="Exit with code 1 if any dependency has no resolved version, or "
             "any requirement failed to parse",
    )
    parser.add_argument(
        "--python-version",
        help="python_version used to evaluate PEP 508 markers "
             "(default: this interpreter)",
    )
    parser.add_argument(
        "--sys-platform",
        help="sys_platform used to evaluate PEP 508 markers "
             "(default: this platform)",
    )
    parser.add_argument(
        "--marker-env",
        action="append",
        metavar="NAME=VALUE",
        help="Additional PEP 508 marker variable; repeatable",
    )
    parser.add_argument(
        "--resolve-from-env",
        action="store_true",
        help="Take exact versions from the installed environment when a "
             "requirement does not pin one",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="List the resolved dependency graph, the resolver and tool used, "
             "and the tool's own output when resolution fails",
    )
    parser.add_argument(
        "--no-native",
        "--no-maven",
        dest="no_native",
        action="store_true",
        help="Never execute project build tooling; analyse manifests statically",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Ask native resolvers not to reach the network",
    )
    parser.add_argument(
        "--require-native-resolution",
        dest="require_native",
        action="store_true",
        help="Exit with code 1 when an ecosystem's native resolver could not "
             "run (default: fall back to static analysis)",
    )
    parser.add_argument(
        "--resolver-timeout",
        "--maven-timeout",
        dest="resolver_timeout",
        type=int,
        default=DEFAULT_RESOLVER_TIMEOUT,
        metavar="SECONDS",
        help=f"Time budget for one native resolution "
             f"(default: {DEFAULT_RESOLVER_TIMEOUT})",
    )
    parser.add_argument(
        "-r", "--recurse",
        action="store_true",
        help="Recurse into subdirectories when scanning a directory",
    )
    parser.add_argument(
        "--clear-cache",
        action="store_true",
        help=f"Delete the local vulnerability cache ({CACHE_FILE}) and exit",
    )

    containers = parser.add_argument_group(
        "container images",
        "Discover the images a project builds and runs (Compose files and "
        "Dockerfiles) and scan them with an installed container scanner.")
    containers.add_argument(
        "--containers", action="store_true",
        help="In addition to manifests, discover and scan container images")
    containers.add_argument(
        "--containers-only", action="store_true",
        help="Scan container images only; skip manifest resolution")
    containers.add_argument(
        "--image", action="append", metavar="REF", default=[],
        help="Scan this image reference; repeatable; implies --containers-only "
             "unless --containers is also given")
    containers.add_argument(
        "--compose-file", action="append", metavar="FILE", default=[],
        help="Use this Compose file instead of discovering them; repeatable "
             "(combined in order, like docker compose -f)")
    containers.add_argument(
        "--compose-profile", action="append", metavar="NAME", default=[],
        help="Activate this Compose profile; repeatable; '*' for all (default: *)")
    containers.add_argument(
        "--scanner", choices=list(SCANNER_NAMES), default="auto",
        help="Container scanner: auto (Trivy, then Grype, then Docker Scout), "
             "scout, trivy or grype")
    containers.add_argument(
        "--include-build-stages", action="store_true",
        help="Also scan the base images of builder stages")
    containers.add_argument(
        "--fixable-only", action="store_true",
        help="Report only image findings for which a fixed version is named")
    containers.add_argument(
        "--show-shadowed", action="store_true",
        help="Also report findings in files overwritten by a later layer")
    containers.add_argument(
        "--check-freshness", action="store_true",
        help="Report newer published images and containers running an "
             "outdated image")
    containers.add_argument(
        "--suggest-tags", nargs="?", const="minor", choices=["minor", "major"],
        help="Look for newer tags in the same track and scan them for "
             "comparison; '=major' also scans higher major versions (slow)")
    containers.add_argument(
        "--check-eol", action="store_true",
        help="Report base images whose product line has reached end of life")
    containers.add_argument(
        "--pull-images", action="store_true",
        help="Allow 'docker pull' of images not present locally (the only "
             "write operation, and opt-in)")
    containers.add_argument(
        "--image-timeout", type=int, default=DEFAULT_IMAGE_TIMEOUT,
        metavar="SECONDS",
        help=f"Time budget for scanning one image (default: {DEFAULT_IMAGE_TIMEOUT})")
    containers.add_argument(
        "--require-container-scan", action="store_true",
        help="Exit with code 1 when container scanning was requested but no "
             "scanner could run, or an image could not be scanned")

    args = parser.parse_args()

    if args.clear_cache:
        clear_cache()
        sys.exit(0)

    scan_paths = [Path(p) for p in (args.paths or ["."])]

    containers_requested = bool(args.containers or args.containers_only or args.image)
    containers_only = bool(args.containers_only or (args.image and not args.containers))
    rerun_paths = " ".join(str(p) for p in scan_paths)

    quiet = args.format == "json"
    if not quiet:
        console.print("[bold]checkdeps[/bold] -- CVE scanner via OSV (https://osv.dev)\n")
        if args.verbose:
            manager = detect_package_manager()
            console.print(
                f"[dim]platform: {describe_platform()}"
                + (f", {manager.display_name} detected" if manager
                   else ", no supported package manager detected")
                + "[/dim]"
            )
        if not containers_only:
            console.print("[dim]Parsing dependency files...[/dim]")

    options = ScanOptions(
        environment=build_environment(args),
        resolver=(VersionResolver.from_installed() if args.resolve_from_env
                  else VersionResolver()),
        skip_dev=args.skip_dev,
        verbose=args.verbose,
        no_native=args.no_native,
        offline=args.offline,
        require_native=args.require_native,
        resolver_timeout=args.resolver_timeout,
        rerun_hint="checkdeps " + ("-r " if args.recurse else "") + rerun_paths,
    )

    if containers_only:
        report = ParseReport()
    else:
        report = discover_and_parse(
            scan_paths, skip_dev=args.skip_dev, options=options, quiet=quiet,
            recurse=args.recurse,
        )

    if not report.dependencies and not containers_requested:
        if args.format == "list":
            print_list_output(report, {}, min_severity=args.min_severity)
        elif quiet:
            print_json_output(report, {}, min_severity=args.min_severity)
        else:
            console.print("[yellow]No dependencies found to scan.[/yellow]")
            _print_issues(report)
        sys.exit(1 if (args.fail_on_unresolved and report.errors) else 0)

    vuln_map: dict = {}
    if report.dependencies:
        if args.verbose and not quiet:
            print_resolved_dependencies(report)
        matchable = sum(1 for d in report.dependencies if d.resolved)
        if not quiet:
            console.print(
                f"\n[dim]Querying OSV API for {matchable} resolved dependencies...[/dim]"
            )
        vuln_map = query_osv(report.dependencies, quiet=quiet)

    creport = None
    container_options = None
    if containers_requested:
        rerun_flag = "--containers-only" if containers_only and not args.image \
            else "--containers"
        container_options = ContainerOptions(
            images=list(args.image),
            compose_files=list(args.compose_file),
            compose_profiles=list(args.compose_profile) or ["*"],
            scanner=args.scanner,
            include_build_stages=args.include_build_stages,
            fixable_only=args.fixable_only,
            show_shadowed=args.show_shadowed,
            check_freshness=args.check_freshness,
            suggest_tags=args.suggest_tags,
            check_eol=args.check_eol,
            pull_images=args.pull_images,
            image_timeout=args.image_timeout,
            offline=args.offline,
            verbose=args.verbose,
            recurse=args.recurse,
            # Explicit images alone mean "scan these", not "discover too".
            discover=not (args.image and not args.containers and not args.containers_only),
            min_severity=args.min_severity,
            rerun_hint=("checkdeps " + rerun_flag + " " + ("-r " if args.recurse else "")
                        + rerun_paths) if not args.image
                       else "checkdeps " + " ".join(f"--image {i}" for i in args.image),
        )
        if not quiet:
            console.print("\n[dim]Scanning container images...[/dim]")
        creport = scan_containers(scan_paths, container_options, report, quiet=quiet)

    count = 0
    if args.format == "list":
        if not containers_only:
            count = print_list_output(report, vuln_map, min_severity=args.min_severity)
        if creport is not None:
            count += print_container_list(creport, container_options)
    elif quiet:
        count = print_json_output(
            report, vuln_map, min_severity=args.min_severity,
            containers=container_json(creport, container_options) if creport else None)
        if creport is not None:
            count += container_vulnerable_count(creport, container_options)
    else:
        if not containers_only:
            if report.dependencies:
                count = print_table_output(report, vuln_map,
                                           min_severity=args.min_severity)
            else:
                console.print("[yellow]No dependencies found to scan.[/yellow]")
                _print_issues(report)
        if creport is not None:
            print_container_report(creport, container_options)
            count += container_vulnerable_count(creport, container_options)
            if creport.missing_tool is not None and not containers_only:
                console.print("  Dependency manifests were still scanned.")

    if args.require_native and any(
            issue.kind == "native_resolution_required" for issue in report.issues):
        sys.exit(1)
    if args.require_container_scan and creport is not None \
            and container_scan_incomplete(creport):
        sys.exit(1)
    if args.fail_on_vuln and count > 0:
        sys.exit(1)
    if args.fail_on_unresolved and (report.unresolved or report.errors):
        sys.exit(1)


if __name__ == "__main__":
    main()
