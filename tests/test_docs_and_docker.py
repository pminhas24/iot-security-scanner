"""The Docker files and setup guide describe what the scanner really does (#15, #49)."""

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


@pytest.mark.parametrize("name", [
    "SETUP.md", "Dockerfile", "docker-compose.yml", "CLAUDE.md"])
def test_nmap_is_gone(name):
    text = read(name).lower()
    assert "nmap" not in text and "scapy" not in text


def test_the_container_gets_no_extra_privileges():
    # A TCP connect scan needs none, and the app runs as a normal user.
    compose = read("docker-compose.yml")
    assert "cap_add" not in compose and "NET_" not in compose
    assert "privileged" not in compose
    assert "USER scanner" in read("Dockerfile")


def test_settings_are_kept_on_the_data_volume():
    # /app is not writable for the scanner user, so saving would fail.
    assert "ENV CONFIG_PATH=/data/config.json" in read("Dockerfile")


def test_setup_guide_does_not_say_that_nothing_leaves_the_computer():
    text = read("SETUP.md")
    assert "Nothing is sent to any external server" not in text
    assert "nvd.nist.gov" in text


def test_claude_md_names_the_real_stack():
    text = read("CLAUDE.md")
    assert "Tailwind via CDN" not in text
    for path in ("static/app.js", "static/app.css", "device_fingerprinting.py"):
        assert path.rsplit("/")[-1] in text


def test_ci_runs_the_docker_image_without_scanning():
    workflow = read(".github/workflows/ci.yml")
    job = workflow[workflow.index("  docker:"):]
    for step in ("docker build", "docker run", "seed_demo_data", "curl"):
        assert step in job
    assert "/api/scan/start" not in job
