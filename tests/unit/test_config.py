"""Unit tests for config loading and validation."""

import pytest
from vexgate_core.config.schema import VexGateConfig
from vexgate_core.models.tenant import Tenant, WazuhConfig


def test_empty_config_defaults():
    cfg = VexGateConfig()
    assert cfg.version == "1"
    assert cfg.tenants == []
    assert cfg.default_llm_provider_id == "ollama"
    assert cfg.correlation.epss_threshold == 0.1
    assert cfg.correlation.cisa_kev_always_affected is True


def test_duplicate_tenant_ids_rejected():
    with pytest.raises(ValueError, match="Tenant IDs must be unique"):
        VexGateConfig(
            tenants=[
                Tenant(id="prod", name="Prod"),
                Tenant(id="prod", name="Prod 2"),
            ]
        )


def test_get_tenant():
    cfg = VexGateConfig(
        tenants=[
            Tenant(id="prod", name="Production"),
            Tenant(id="staging", name="Staging"),
        ]
    )
    t = cfg.get_tenant("prod")
    assert t is not None
    assert t.name == "Production"
    assert cfg.get_tenant("unknown") is None


def test_config_loader_missing_file():
    from vexgate_core.config.loader import load_config

    cfg = load_config("/nonexistent/path/config.yaml")
    assert isinstance(cfg, VexGateConfig)
    assert cfg.tenants == []


def test_config_loader_with_yaml(tmp_path):
    from vexgate_core.config.loader import load_config

    yaml_content = """
version: "1"
organization_id: test-org
tenants:
  - id: prod
    name: Production
    enabled: true
llm:
  - id: ollama
    provider: ollama
    model: llama3.1:8b
    base_url: http://localhost:11434
"""
    config_file = tmp_path / "config.yaml"
    config_file.write_text(yaml_content)

    cfg = load_config(str(config_file))
    assert cfg.organization_id == "test-org"
    assert len(cfg.tenants) == 1
    assert cfg.tenants[0].id == "prod"
    assert len(cfg.llm) == 1
    assert cfg.llm[0].model == "llama3.1:8b"
