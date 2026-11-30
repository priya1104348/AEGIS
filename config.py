"""
config.py
----------
Configuration System
Loads settings from config.yaml (or config.local.yaml for overrides).
Provides typed access to every platform setting with sensible defaults.
Any setting can also be overridden by an environment variable.

Priority (highest first):
  1. Environment variables  (PENTEST_SMTP_HOST, etc.)
  2. config.local.yaml      (local machine overrides, git-ignored)
  3. config.yaml            (project defaults, committed to repo)
  4. Hard-coded defaults    (in this file)
"""

import os
import yaml
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent
CONFIG_FILE  = PROJECT_ROOT / "config.yaml"
LOCAL_CONFIG = PROJECT_ROOT / "config.local.yaml"


# ── DEFAULT VALUES ────────────────────────────────────────────
DEFAULTS = {
    "scanner": {
        "max_pages":    20,
        "timeout":      10,
        "verify_ssl":   False,
        "plugins":      "all",       # "all" or list e.g. ["sqli","xss"]
        "max_payloads": 6,
    },
    "stealth": {
        "enabled":      False,
        "min_delay":    0.1,
        "max_delay":    0.5,
        "rotate_ua":    True,
        "rotate_ref":   True,
        "proxy":        None,
    },
    "auth": {
        "method":       None,        # "form" | "basic" | "bearer" | "cookie"
        "login_url":    "/login",
        "username":     None,
        "password":     None,
        "token":        None,
    },
    "smtp": {
        "host":         "smtp.gmail.com",
        "port":         587,
        "user":         None,
        "password":     None,
        "from":         "pentest@company.com",
        "to":           "security@company.com",
    },
    "alerts": {
        "on_critical":  True,
        "on_high":      False,
        "send_email":   False,
    },
    "reports": {
        "export_pdf":   True,
        "output_dir":   "reports",
    },
    "database": {
        "backend":      "json",      # "json" | "sqlite"
        "sqlite_path":  "database/pentest.db",
        "json_path":    "database/logs.json",
    },
    "dashboard": {
        "host":         "127.0.0.1",
        "port":         5001,
        "debug":        False,
    },
    "schedule": {
        "enabled":      False,
        "interval_min": 60,          # Re-scan every N minutes
        "watch_mode":   False,
    },
}


class Config:
    """
    Singleton config object.
    Access settings like: cfg.scanner.max_pages, cfg.smtp.host
    All values are str/int/bool/list — no nested dict access needed.
    """

    def __init__(self):
        self._data = self._deep_copy(DEFAULTS)
        self._load_yaml(CONFIG_FILE)
        self._load_yaml(LOCAL_CONFIG)     # Local overrides
        self._load_env()                  # Env var overrides

    @staticmethod
    def _deep_copy(d: dict) -> dict:
        import copy
        return copy.deepcopy(d)

    def _load_yaml(self, path: Path):
        """Merge a YAML file into the current config (if it exists)."""
        if not path.exists():
            return
        try:
            with open(path) as f:
                data = yaml.safe_load(f) or {}
            self._merge(self._data, data)
        except Exception as e:
            print(f"[Config] Warning: could not load {path}: {e}")

    def _merge(self, base: dict, override: dict):
        """Recursively merge override into base."""
        for k, v in override.items():
            if k in base and isinstance(base[k], dict) and isinstance(v, dict):
                self._merge(base[k], v)
            else:
                base[k] = v

    def _load_env(self):
        """
        Read environment variables with prefix PENTEST_.
        Format: PENTEST_<SECTION>_<KEY>
        Examples:
          PENTEST_SMTP_HOST=smtp.gmail.com
          PENTEST_SCANNER_MAX_PAGES=50
          PENTEST_STEALTH_ENABLED=true
        """
        prefix = "PENTEST_"
        for key, val in os.environ.items():
            if not key.startswith(prefix):
                continue
            parts = key[len(prefix):].lower().split("_", 1)
            if len(parts) != 2:
                continue
            section, field = parts
            if section in self._data and field in self._data[section]:
                # Type-coerce to match the default type
                orig = self._data[section][field]
                try:
                    if isinstance(orig, bool):
                        self._data[section][field] = val.lower() in ("1", "true", "yes")
                    elif isinstance(orig, int):
                        self._data[section][field] = int(val)
                    elif isinstance(orig, float):
                        self._data[section][field] = float(val)
                    else:
                        self._data[section][field] = val
                except Exception:
                    self._data[section][field] = val

    def __getattr__(self, section: str):
        """
        Allow attribute-style access: cfg.scanner, cfg.smtp, etc.
        Returns a _Section object with attribute access to its keys.
        """
        if section.startswith("_"):
            raise AttributeError(section)
        if section in self._data:
            return _Section(self._data[section])
        raise AttributeError(f"No config section '{section}'")

    def get(self, section: str, key: str, fallback=None):
        """Direct dict-style access with fallback."""
        return self._data.get(section, {}).get(key, fallback)

    def set(self, section: str, key: str, value):
        """Override a value at runtime (does not persist to file)."""
        if section not in self._data:
            self._data[section] = {}
        self._data[section][key] = value

    def to_dict(self) -> dict:
        """Return the full config as a plain dict."""
        return self._deep_copy(self._data)

    def show(self):
        """Pretty-print current config (masks passwords)."""
        import json
        safe = self.to_dict()
        for section in safe.values():
            if isinstance(section, dict):
                for k in ("password", "token", "pass"):
                    if k in section and section[k]:
                        section[k] = "***"
        print(json.dumps(safe, indent=2))

    def write_default_yaml(self, path: Path = None):
        """Write the current config to a YAML file (useful for first-time setup)."""
        path = path or CONFIG_FILE
        with open(path, "w") as f:
            yaml.dump(self._data, f, default_flow_style=False, sort_keys=True)
        print(f"[Config] Written to {path}")


class _Section:
    """Attribute-access wrapper for a config section dict."""
    def __init__(self, data: dict):
        object.__setattr__(self, "_data", data)

    def __getattr__(self, key: str):
        d = object.__getattribute__(self, "_data")
        if key in d:
            return d[key]
        raise AttributeError(f"No config key '{key}'")

    def __setattr__(self, key: str, value):
        object.__getattribute__(self, "_data")[key] = value

    def __repr__(self):
        return repr(object.__getattribute__(self, "_data"))

    def get(self, key: str, fallback=None):
        return object.__getattribute__(self, "_data").get(key, fallback)


# ── GLOBAL SINGLETON ─────────────────────────────────────────
cfg = Config()


# ── WRITE DEFAULT config.yaml IF NOT PRESENT ─────────────────
def ensure_config():
    """Create config.yaml from defaults if it doesn't exist."""
    if not CONFIG_FILE.exists():
        cfg.write_default_yaml()
        print(f"[Config] Created default config at {CONFIG_FILE}")
    return cfg


# ─────────────────────────────────────────────
# Example usage / self-test
# ─────────────────────────────────────────────
if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(PROJECT_ROOT))

    # Write a default config.yaml
    ensure_config()

    # Show current effective config
    print("\n=== Current Config ===")
    cfg.show()

    # Attribute access
    print(f"\nscanner.max_pages  = {cfg.scanner.max_pages}")
    print(f"stealth.enabled    = {cfg.stealth.enabled}")
    print(f"reports.export_pdf = {cfg.reports.export_pdf}")
    print(f"database.backend   = {cfg.database.backend}")
    print(f"dashboard.port     = {cfg.dashboard.port}")

    # Override at runtime
    cfg.set("scanner", "max_pages", 50)
    print(f"\nAfter set: scanner.max_pages = {cfg.scanner.max_pages}")

    # Env var override simulation
    os.environ["PENTEST_STEALTH_ENABLED"] = "true"
    cfg2 = Config()
    print(f"Via env var: stealth.enabled = {cfg2.stealth.enabled}")
