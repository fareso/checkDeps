import pytest

import checkdeps
from checkdeps import Dependency, ParseIssue, ParseReport, Vulnerability


def test_list_hides_clean_dependencies_and_filters_findings(capsys):
    report = ParseReport(
        dependencies=[
            Dependency("vulnerable", "1.0", "PyPI", "requirements.txt"),
            Dependency("clean", "2.0", "npm", "package.json"),
            Dependency("unpinned", None, "PyPI", "requirements.txt"),
            Dependency("low-only", "1.0", "PyPI", "requirements.txt"),
        ],
        inactive=[Dependency("skipped", "1.0", "PyPI", "requirements.txt",
                             active=False, marker="sys_platform == 'linux'")],
        issues=[ParseIssue("parse_error", "error", "Invalid requirement",
                           "requirements.txt", line=5)],
    )
    high = Vulnerability("GHSA-high", "Full summary [with brackets]", "HIGH",
                         8.0, aliases=["CVE-2026-1234"], published="2026-01-01",
                         next_safe_version="1.1")
    low = Vulnerability("GHSA-low", "Low finding", "LOW", 2.0)
    assert checkdeps.print_list_output(report, {0: [low, high], 3: [low]}, "HIGH") == 1
    output = capsys.readouterr().out
    for expected in ("- vulnerable 1.0", "- unpinned (unresolved)",
                     "- skipped 1.0", "indeterminate", "Skipped by marker",
                     "GHSA-high", "CVE-2026-1234", "Full summary [with brackets]",
                     "Published: 2026-01-01", "Next safe version: 1.1",
                     "requirements.txt:5: Invalid requirement"):
        assert expected in output
    assert "GHSA-low" not in output
    assert "- clean 2.0" not in output
    assert "- low-only 1.0" not in output
    assert "No vulnerabilities found at the selected severity threshold." not in output


@pytest.mark.parametrize("has_dependencies", [False, True])
def test_list_cli_and_failure_exit(monkeypatch, capsys, has_dependencies):
    report = ParseReport(dependencies=[
        Dependency("example", "1.0", "PyPI", "requirements.txt")
    ] if has_dependencies else [])
    monkeypatch.setattr(checkdeps, "discover_and_parse", lambda *a, **kw: report)
    monkeypatch.setattr(checkdeps, "query_osv", lambda *a, **kw: {
        0: [Vulnerability("GHSA-example", "Example", "HIGH", None)]
    })
    monkeypatch.setattr("sys.argv", ["checkdeps", "--format", "list", "--fail-on-vuln"])
    with pytest.raises(SystemExit) as exc:
        checkdeps.main()
    assert exc.value.code == (1 if has_dependencies else 0)
    output = capsys.readouterr().out
    assert ("- example 1.0" if has_dependencies else "No dependencies found") in output
