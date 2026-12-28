"""Unit tests for OpenVEX models."""

import pytest
from vexgate_core.models.vex import (
    IaCEvidenceRef,
    VexDocument,
    VexJustification,
    VexProduct,
    VexStatement,
    VexStatus,
    VexVulnerability,
)


def make_statement(status: VexStatus, justification: VexJustification | None = None) -> VexStatement:
    return VexStatement(
        vulnerability=VexVulnerability(id="CVE-2023-1234", cvss_score=9.8),
        products=[VexProduct(id="pkg:deb/ubuntu/openssl@3.0.2", name="openssl", wazuh_agent_id="001")],
        status=status,
        justification=justification,
        confidence_score=0.9,
    )


def test_not_affected_with_justification():
    stmt = make_statement(VexStatus.NOT_AFFECTED, VexJustification.PROTECTED_AT_PERIMETER)
    assert stmt.status == VexStatus.NOT_AFFECTED
    assert stmt.justification == VexJustification.PROTECTED_AT_PERIMETER


def test_justification_rejected_for_affected():
    with pytest.raises(ValueError, match="justification is only valid when status=not_affected"):
        make_statement(VexStatus.AFFECTED, VexJustification.PROTECTED_AT_PERIMETER)


def test_invalidation():
    stmt = make_statement(VexStatus.NOT_AFFECTED, VexJustification.PROTECTED_AT_PERIMETER)
    assert stmt.is_valid
    stmt.invalidate("IaC drift: port now exposed")
    assert not stmt.is_valid
    assert stmt.status == VexStatus.UNDER_INVESTIGATION
    assert stmt.invalidated_reason == "IaC drift: port now exposed"


def test_vex_document_openvex_export():
    stmt = make_statement(VexStatus.NOT_AFFECTED, VexJustification.PROTECTED_AT_PERIMETER)
    stmt.iac_evidences = [
        IaCEvidenceRef(
            repo_id="infra-terraform",
            repo_url="https://github.com/acme/infra",
            file_path="modules/network/main.tf",
            line_start=42,
            line_end=55,
            commit_sha="abc1234",
            excerpt='ingress { from_port = 443 }',
            control_type="SecurityGroup",
        )
    ]
    doc = VexDocument(statements=[stmt])
    d = doc.to_openvex_dict()

    assert d["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert len(d["statements"]) == 1
    s = d["statements"][0]
    assert s["status"] == "not_affected"
    assert s["justification"] == "protected_at_perimeter"
    assert len(s["vexgate:evidences"]) == 1
    assert s["vexgate:evidences"][0]["commit"] == "abc1234"


def test_vuln_fingerprint():
    from vexgate_core.models.vuln import WazuhVulnerability, WazuhVulnSeverity

    v = WazuhVulnerability(
        cve="CVE-2023-1234",
        package_name="openssl",
        package_version="3.0.2",
        severity=WazuhVulnSeverity.CRITICAL,
    )
    assert v.fingerprint == "CVE-2023-1234::openssl::3.0.2"
