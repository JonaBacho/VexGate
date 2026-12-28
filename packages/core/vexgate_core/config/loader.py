"""Config loader — supports YAML with ${ENV_VAR} expansion."""

import os
import re
from pathlib import Path

import yaml

from .schema import VexGateConfig


_ENV_VAR_RE = re.compile(r"\$\{([^}]+)\}")


def _expand_env_vars(value: str) -> str:
    def replace(m: re.Match[str]) -> str:
        var_name = m.group(1)
        env_val = os.environ.get(var_name)
        if env_val is None:
            return m.group(0)  # leave unexpanded if not set
        return env_val

    return _ENV_VAR_RE.sub(replace, value)


def _expand_dict(obj: object) -> object:
    if isinstance(obj, dict):
        return {k: _expand_dict(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_expand_dict(item) for item in obj]
    if isinstance(obj, str):
        return _expand_env_vars(obj)
    return obj


def load_config(path: str | Path | None = None) -> VexGateConfig:
    if path is None:
        path = os.environ.get("VEXGATE_CONFIG_PATH", "config/example.config.yaml")

    config_path = Path(path)
    if not config_path.exists():
        return VexGateConfig()

    with config_path.open() as f:
        raw = yaml.safe_load(f)

    if raw is None:
        return VexGateConfig()

    expanded = _expand_dict(raw)
    return VexGateConfig.model_validate(expanded)
