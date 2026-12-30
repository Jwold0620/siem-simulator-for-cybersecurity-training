import json
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
BOTH = ["-f", "docker-compose.yml", "-f", "docker-compose.dev.yml"]
needs_docker = pytest.mark.skipif(shutil.which("docker") is None, reason="docker is not installed")


def compose(*args):
    return subprocess.run(["docker", "compose", *args], cwd=REPO, capture_output=True, text=True, timeout=60)


def config(*files):
    run = compose(*files, "config", "--format", "json")
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


@needs_docker
def test_compose_config_valid():
    assert compose("config", "-q").returncode == 0
    assert compose(*BOTH, "config", "-q").returncode == 0


@needs_docker
def test_ports_bound_to_localhost():
    for files in ([], BOTH):
        published = [p for s in config(*files)["services"].values() for p in s.get("ports", [])]
        assert published and all(p["host_ip"] == "127.0.0.1" for p in published)


@needs_docker
def test_console_port_published_on_localhost():
    ports = config()["services"]["sim"].get("ports", [])
    assert any(str(p["published"]) == "8080" and p["target"] == 8080 and p["host_ip"] == "127.0.0.1" for p in ports)


def test_readme_covers_essentials():
    text = (REPO / "README.md").read_text()
    for needle in ("src/siemsim/scenarios", "docker compose up -d", "docker compose down -v", ".wslconfig",
                   "http://localhost:8080", "start.bat"):
        assert needle in text, f"README is missing {needle!r}"


@needs_docker
def test_splunk_service_matches_spec():
    splunk = config()["services"]["splunk"]
    assert splunk["image"] == "splunk/splunk:10.9.0"
    env = splunk["environment"]
    assert env["SPLUNK_START_ARGS"] == "--accept-license"
    assert env["SPLUNK_GENERAL_TERMS"] == "--accept-sgt-current-at-splunk-com"
    assert env["SPLUNK_LICENSE_URI"] == "Free"


@needs_docker
def test_sim_service_matches_spec():
    whole = config()
    assert whole["name"] == "siemsim" and set(whole["volumes"]) == {"splunk-etc", "splunk-var", "sim-data"}
    sim, splunk = whole["services"]["sim"], whole["services"]["splunk"]
    assert Path(sim["build"]["context"]) == REPO and "splunk" in sim["depends_on"]
    mounts = {(v["source"].replace(str(REPO), "."), v["target"], v.get("read_only", False)) for v in sim["volumes"]}
    assert mounts == {("sim-data", "/data", False), ("./detections", "/app/detections", False),
                      ("./settings.toml", "/app/settings.toml", True)}
    env = sim["environment"]
    assert env["SIEMSIM_SETTINGS"] == "/app/settings.toml" and "splunk" in env["NO_PROXY"].split(",")
    assert env["SPLUNK_PASSWORD"] == splunk["environment"]["SPLUNK_PASSWORD"]  # the same defaults on both sides
    assert env["SIEMSIM_HEC_TOKEN"] == splunk["environment"]["SPLUNK_HEC_TOKEN"]


def test_dockerfile_matches_spec():
    lines = [ln.strip() for ln in (REPO / "Dockerfile").read_text().splitlines() if ln.strip() and not ln.startswith("#")]
    assert lines[0] == "FROM python:3.12-slim"
    assert any(ln.startswith("RUN pip install") and ln.endswith(" .") for ln in lines)
    assert lines[-1] == 'CMD ["siemsim", "serve"]'
    ignored = (REPO / ".dockerignore").read_text().split()
    assert {".git", ".venv", ".env", ".superpowers", "**/__pycache__"} <= set(ignored)


def test_gitattributes_forces_lf():
    assert "* text=auto eol=lf" in (REPO / ".gitattributes").read_text().splitlines()


def test_package_installs_the_command():
    project = tomllib.loads((REPO / "pyproject.toml").read_text())["project"]
    assert project["scripts"]["siemsim"] == "siemsim.cli:main"
    assert project["requires-python"] == ">=3.12"


def test_windows_launcher_present():
    start = (REPO / "start.bat").read_text()
    assert "docker compose up -d" in start  # the launcher brings the stack up
    assert "localhost:8080" in start  # and opens the console
    assert "docker compose down" in (REPO / "stop.bat").read_text()
    assert (REPO / "scripts" / "Install-Desktop-Shortcut.ps1").exists()  # the optional app-icon step


def test_windows_scripts_are_crlf():
    # .gitattributes forces eol=lf on every text file; cmd.exe and PowerShell want CRLF, so the launcher
    # scripts must opt back out or Windows gets a broken .bat
    attrs = (REPO / ".gitattributes").read_text().splitlines()
    assert "*.bat text eol=crlf" in attrs
    assert "*.ps1 text eol=crlf" in attrs
