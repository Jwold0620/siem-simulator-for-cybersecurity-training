from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from siemsim.db import Store
from siemsim.settings import SettingsError, load_settings, world_epoch, world_seed

REPO = Path(__file__).resolve().parents[1]


def write(tmp_path, text):
    path = tmp_path / "settings.toml"
    path.write_text(text)
    return path


def test_load_settings_defaults(tmp_path):
    s = load_settings(write(tmp_path, ""))
    assert (s.world.seed, s.world.timezone, s.budget.daily_mb) == (0, "", 400)
    assert (s.shift.default_length_min, s.shift.default_tier, s.storage.splunk_max_gb) == (90, 1, 20)
    assert (s.paths.db, s.paths.detections) == ("/data/siemsim.db", "/app/detections")
    assert (s.splunk.hec_url, s.splunk.api_url, s.splunk.web_url) == (
        "http://splunk:8088", "http://splunk:8089", "http://localhost:8000")
    assert load_settings(tmp_path / "missing.toml") == s  # no file: the defaults
    assert load_settings(REPO / "settings.toml") == s  # the shipped file spells the defaults out


def test_settings_reject_budget_over_450(tmp_path):
    assert load_settings(write(tmp_path, "[budget]\ndaily_mb = 450\n")).budget.daily_mb == 450
    with pytest.raises(SettingsError, match="daily_mb"):
        load_settings(write(tmp_path, "[budget]\ndaily_mb = 451\n"))


def test_settings_reject_unknown_timezone(tmp_path):
    assert load_settings(write(tmp_path, '[world]\ntimezone = "America/Chicago"\n')).world.timezone == "America/Chicago"
    with pytest.raises(SettingsError, match="timezone"):
        load_settings(write(tmp_path, '[world]\ntimezone = "Mars/Olympus_Mons"\n'))


def test_settings_reject_tier_3(tmp_path):
    with pytest.raises(SettingsError, match="default_tier"):
        load_settings(write(tmp_path, "[shift]\ndefault_tier = 3\n"))


@pytest.mark.parametrize("text, named", [
    ("[shift]\ndefault_length_min = 45\n", "default_length_min"),
    ("[storage]\nsplunk_max_gb = 4\n", "splunk_max_gb"),
    ("[storage]\nsplunk_max_gb = 501\n", "splunk_max_gb"),
    ("[budget]\ndaily_mb = 0\n", "daily_mb"),
    ('[budget]\ndaily_mb = "400"\n', "daily_mb"),      # a number in quotes is a string
    ("[budget]\ndaily_mb = true\n", "daily_mb"),
    ("[world]\nseed = -1\n", "seed"),
    ("[budget]\ndaily_mbb = 300\n", "daily_mbb"),      # a misspelt key is named, not ignored
    ("[budgets]\ndaily_mb = 300\n", "budgets"),
    ("[world\n", "settings.toml"),                      # not TOML: the file is named
])
def test_settings_reject_mistakes(tmp_path, text, named):
    with pytest.raises(SettingsError, match=named):
        load_settings(write(tmp_path, text))


def test_world_seed_picked_once_and_kept(tmp_path):
    store = Store(tmp_path / "sim.db")
    store.migrate()
    defaults = load_settings(tmp_path / "none.toml")
    first = world_seed(store, defaults)
    assert first != 0 and world_seed(store, defaults) == first
    store.close()
    store = Store(tmp_path / "sim.db")
    assert world_seed(store, defaults) == first  # kept across restarts
    assert world_seed(store, load_settings(write(tmp_path, "[world]\nseed = 42\n"))) == 42
    store.close()


def test_world_epoch_is_the_first_start_date(tmp_path):
    store = Store(tmp_path / "sim.db")
    store.migrate()
    assert world_epoch(store, clock=lambda: datetime(2026, 12, 30, 23, 59, tzinfo=UTC)) == date(2026, 12, 30)
    assert world_epoch(store, clock=lambda: datetime(2027, 1, 5, tzinfo=UTC)) == date(2026, 12, 30)
    store.close()
