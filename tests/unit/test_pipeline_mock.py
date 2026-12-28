"""Unit tests for the triage pipeline in mock mode (no LLM)."""

import pytest
from vexgate_core.config.schema import VexGateConfig
from vexgate_core.models.tenant import Tenant
from vexgate_core.models.vuln import WazuhAgent, WazuhVulnerability, WazuhVulnSeverity
from vexgate_core.models.vex import VexStatus


@pytest.mark.asyncio
async def test_pipeline_mock_mode():
    from vexgate_agent.pipeline import TriagePipeline

    cfg = VexGateConfig(tenants=[Tenant(id="test", name="Test")])
    pipeline = TriagePipeline(cfg, mock_mode=True)

    vuln = WazuhVulnerability(
        cve="CVE-2023-9999",
        package_name="libc",
        package_version="2.35",
        severity=WazuhVulnSeverity.HIGH,
    )
    agent = WazuhAgent(id="001", name="web-server-01")

    result = await pipeline.triage_single(
        vuln=vuln,
        agent=agent,
        tenant_id="test",
        wazuh_instance_id="wazuh-test",
    )

    assert result.vuln_id == "CVE-2023-9999"
    assert result.asset_id == "001"
    assert result.statement.status in list(VexStatus)
    assert 0.0 <= result.statement.confidence_score <= 1.0
    assert result.llm_invoked is False
