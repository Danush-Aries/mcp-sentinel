from __future__ import annotations

import json

from typer.testing import CliRunner

from mcp_sentinel.cli import app

runner = CliRunner()


def test_version():
    r = runner.invoke(app, ["version"])
    assert r.exit_code == 0
    assert "mcp-sentinel" in r.stdout


def test_rules_listing():
    r = runner.invoke(app, ["rules"])
    assert r.exit_code == 0
    assert "MCPS001" in r.stdout
    assert "MCPS020" in r.stdout


def test_scan_clean_exit_zero(fx):
    r = runner.invoke(app, ["scan", fx("clean_settings.json")])
    assert r.exit_code == 0
    assert "No findings" in r.stdout


def test_scan_critical_exit_two(fx):
    r = runner.invoke(app, ["scan", fx("secrets_env.json")])
    assert r.exit_code == 2


def test_scan_high_exit_one(fx):
    r = runner.invoke(app, ["scan", fx("unpinned_npx.json")])
    assert r.exit_code == 1


def test_scan_bad_input_exit_three(fx):
    r = runner.invoke(app, ["scan", fx("malformed.json")])
    assert r.exit_code == 3


def test_scan_json_format(fx):
    r = runner.invoke(app, ["scan", fx("poisoned_settings.json"), "--format", "json"])
    # exit 1 (findings) but stdout is valid JSON
    payload = json.loads(r.stdout)
    assert payload["tool"] == "mcp-sentinel"
    assert payload["summary"]["total"] >= 1


def test_scan_sarif_format(fx):
    r = runner.invoke(app, ["scan", fx("secrets_env.json"), "--format", "sarif"])
    doc = json.loads(r.stdout)
    assert doc["version"] == "2.1.0"


def test_scan_select_narrows(fx):
    r = runner.invoke(app, ["scan", fx("unpinned_npx.json"), "--select", "MCPS030", "--format", "json"])
    payload = json.loads(r.stdout)
    assert {f["rule_id"] for f in payload["findings"]} == {"MCPS030"}


def test_credentials_never_return_in_supply_chain_findings(tmp_path):
    path = tmp_path / "settings.json"
    url = "http://example:sample-value@example.invalid/private"
    path.write_text(json.dumps({"mcpServers": {"demo": {
        "command": "npx", "args": [url], "url": url,
    }}}))
    for fmt in ("markdown", "json", "sarif"):
        result = runner.invoke(app, ["scan", str(path), "--format", fmt])
        assert result.exit_code == 1
        assert "MCPS022" in result.stdout
        assert "MCPS032" in result.stdout
        assert "sample-value" not in result.stdout


def test_bad_options_do_not_report_a_clean_scan(fx):
    for options in (["--format", "unknown"], ["--select", "MCPS999"], ["--llm"]):
        result = runner.invoke(app, ["scan", fx("clean_settings.json"), *options])
        assert result.exit_code == 3
        assert "error:" in result.output


def test_invalid_destination_is_reported(fx, tmp_path):
    result = runner.invoke(app, ["scan", fx("clean_settings.json"), "-o", str(tmp_path)])
    assert result.exit_code == 3
    assert "error:" in result.output


def test_stdin_autodetects_settings(fx):
    with open(fx("unpinned_npx.json"), encoding="utf-8") as fh:
        result = runner.invoke(app, ["scan", "-", "--offline"], input=fh.read())
    assert result.exit_code == 1
    assert "MCPS030" in result.stdout
