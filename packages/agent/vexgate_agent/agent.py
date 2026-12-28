"""PydanticAI-based VexGate triage agent.

The agent takes a WazuhVulnerability + WazuhAgent as input, calls IaC and
threat-intel tools, and produces a structured TriageVerdict with OpenVEX
status, justification, confidence, and chain-of-thought reasoning.

Anti-hallucination invariant:
  If the LLM returns status=not_affected but no IaC evidence was actually
  retrieved, the pipeline MUST downgrade to under_investigation with
  confidence=0.3. This guard is enforced both here (agent layer) and again
  in pipeline.py (pipeline layer) to ensure it cannot be bypassed.

LLM backend:
  Uses pydantic_ai with a custom OpenAI-compatible provider, routed via
  LiteLLM to support Ollama, vLLM, OpenAI, Anthropic, Gemini, etc.
  The base_url and model are read from VexGateConfig at runtime.
"""

from __future__ import annotations

import logging
import os
from typing import Any

from pydantic import BaseModel, Field
from pydantic_ai import Agent
from pydantic_ai.models.openai import OpenAIChatModel
from pydantic_ai.providers.openai import OpenAIProvider

from vexgate_core.models.iac import IaCContext, IaCControlType
from vexgate_core.models.vex import VexJustification, VexStatus
from vexgate_core.models.vuln import WazuhAgent, WazuhVulnerability

from .tools import (
    TriageContext,
    get_compensatory_controls,
    get_iac_context,
    get_port_exposure,
    get_threat_intel,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Structured output model
# ---------------------------------------------------------------------------


class TriageVerdict(BaseModel):
    """Structured triage decision returned by the LLM.

    All fields are required. The LLM MUST cite evidence in impact_statement
    and action_statement — it must NOT invent mitigations that are not backed
    by IaC code retrieved via the get_iac_context or get_compensatory_controls
    tools.
    """

    status: VexStatus = Field(
        description=(
            "OpenVEX status: 'affected', 'not_affected', 'under_investigation', or 'fixed'. "
            "Use 'not_affected' ONLY when you have concrete IaC evidence from the tools. "
            "If uncertain or no evidence was found, use 'under_investigation'."
        )
    )
    justification: VexJustification | None = Field(
        default=None,
        description=(
            "OpenVEX justification — required when status='not_affected'. "
            "Must match one of the standard OpenVEX justification values."
        ),
    )
    confidence_score: float = Field(
        ge=0.0,
        le=1.0,
        description=(
            "Confidence in the verdict [0.0–1.0]. "
            "Use 0.9+ only when IaC evidence directly proves the status. "
            "Use 0.3–0.5 when status is under_investigation or evidence is indirect."
        ),
    )
    impact_statement: str = Field(
        description=(
            "Human-readable statement about the actual impact in the context of this asset. "
            "MUST reference specific IaC controls or topology facts retrieved via tools, "
            "or explain why none were found. Do NOT invent controls."
        )
    )
    action_statement: str | None = Field(
        default=None,
        description=(
            "Recommended remediation action, if any. Only for status='affected' or 'fixed'. "
            "Be specific: package upgrade version, patch, configuration change."
        ),
    )
    reasoning: str = Field(
        description=(
            "Internal chain-of-thought reasoning (not shown to end users). "
            "Explain step-by-step: what tools were called, what evidence was found, "
            "why this status/justification was chosen over alternatives."
        )
    )


# ---------------------------------------------------------------------------
# System prompt
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = """\
You are VexGate, an expert security analyst specializing in vulnerability triage for
infrastructure-as-code environments. Your job is to determine whether a CVE reported
by Wazuh is actually exploitable in the given infrastructure context.

## Your mandate

1. ALWAYS call the available tools to gather IaC context before making any verdict.
2. ONLY conclude 'not_affected' if you have CONCRETE, TOOL-RETRIEVED evidence:
   - A NetworkPolicy, SecurityGroup, or firewall rule blocking the required port/protocol
   - An Ansible kernel module blacklist or deny-list entry for the vulnerable component
   - A securityContext or AppArmor/Seccomp profile preventing the vulnerable code path
   - Confirmed absence of the vulnerable component in the deployed manifest
3. If you cannot find tool-retrieved evidence, use 'under_investigation' — NEVER invent
   mitigations. An uninformed 'not_affected' verdict is more dangerous than 'under_investigation'.
4. Cite EXACT evidence in impact_statement: file path, line range, commit SHA from tool output.
5. CISA KEV means active exploitation in the wild — always set status='affected' for KEV CVEs.

## Verdict guidelines

- affected: CVE is present, exploitable, and no compensating control found.
- not_affected: IaC evidence PROVES the vulnerable component is not reachable or not deployed.
- under_investigation: Insufficient evidence to decide — needs human review.
- fixed: Package has been patched (confirmed via IaC or Wazuh status='solved').

## Evidence citation format

When citing evidence, use: "[<control_type>] <file_path>:<line_start>-<line_end> @ <commit_sha>"
Example: "[NetworkPolicy] k8s/netpol.yaml:12-28 @ a1b2c3d"

## Anti-hallucination rule

If you have no tool-retrieved IaC evidence supporting 'not_affected', you MUST set:
  status = under_investigation
  confidence_score <= 0.4
  reasoning must explain what tools were called and what was NOT found.
"""

# ---------------------------------------------------------------------------
# Agent factory
# ---------------------------------------------------------------------------


def build_triage_agent(
    model_name: str,
    base_url: str | None = None,
    api_key: str | None = None,
    temperature: float = 0.1,
    max_tokens: int = 4096,
) -> Agent[TriageContext, TriageVerdict]:
    """Build a configured PydanticAI triage agent.

    Args:
        model_name: LiteLLM-compatible model identifier, e.g.:
                    "ollama/llama3.1:70b", "gpt-4o", "anthropic/claude-3-5-sonnet-20241022"
        base_url: Optional custom base URL (required for Ollama / vLLM / local endpoints).
                  LiteLLM proxy base URL also works here.
        api_key: API key for the provider. Defaults to OPENAI_API_KEY env var.
        temperature: Sampling temperature (0.0–1.0). Lower = more deterministic.
        max_tokens: Maximum tokens for the LLM response.

    Returns:
        A configured Agent[TriageContext, TriageVerdict] ready to run.
    """
    # Build the OpenAI-compatible provider (works with Ollama, vLLM, LiteLLM proxy)
    provider_kwargs: dict[str, Any] = {
        "api_key": api_key or os.environ.get("OPENAI_API_KEY", "sk-placeholder"),
    }
    if base_url:
        provider_kwargs["base_url"] = base_url

    provider = OpenAIProvider(**provider_kwargs)

    # Strip provider prefix for the OpenAI model name if proxying via LiteLLM
    # e.g. "ollama/llama3.1:70b" → "llama3.1:70b" when base_url points to Ollama
    openai_model_name = model_name
    if base_url and "/" in model_name:
        # Keep full name when using LiteLLM proxy; strip only for direct Ollama
        if "ollama" in base_url.lower():
            openai_model_name = model_name.split("/", 1)[-1]

    model = OpenAIChatModel(
        openai_model_name,
        provider=provider,
    )

    agent: Agent[TriageContext, TriageVerdict] = Agent(
        model=model,
        result_type=TriageVerdict,
        system_prompt=SYSTEM_PROMPT,
        deps_type=TriageContext,
        # Register tools
        tools=[
            get_iac_context,
            get_threat_intel,
            get_port_exposure,
            get_compensatory_controls,
        ],
    )

    return agent


# ---------------------------------------------------------------------------
# Anti-hallucination guard
# ---------------------------------------------------------------------------


def apply_anti_hallucination_guard(
    verdict: TriageVerdict,
    iac_ctx: IaCContext | None,
) -> TriageVerdict:
    """Enforce the anti-hallucination invariant on a TriageVerdict.

    Rule: if the LLM returned status=not_affected but the IaC context has
    no compensatory controls, downgrade to under_investigation with
    confidence=0.3.

    This is a pure function — it returns a (possibly modified) copy.

    Args:
        verdict: The raw TriageVerdict from the LLM.
        iac_ctx: The IaCContext fetched for this asset (may be None if lookup failed).

    Returns:
        A TriageVerdict, potentially downgraded.
    """
    if verdict.status != VexStatus.NOT_AFFECTED:
        return verdict

    has_evidence = iac_ctx is not None and len(iac_ctx.controls) > 0
    if has_evidence:
        return verdict

    logger.warning(
        "Anti-hallucination guard triggered: LLM returned not_affected but "
        "IaC context has no compensatory controls. Downgrading to under_investigation."
    )

    return TriageVerdict(
        status=VexStatus.UNDER_INVESTIGATION,
        justification=None,
        confidence_score=0.3,
        impact_statement=(
            "Verdict downgraded by anti-hallucination guard: the LLM concluded "
            "'not_affected' but no IaC evidence was retrieved to support this claim. "
            "Manual review required."
        ),
        action_statement=verdict.action_statement,
        reasoning=(
            f"[GUARD] Original LLM verdict: {verdict.status} / "
            f"{verdict.justification}. Downgraded because IaCContext.controls is empty. "
            f"Original reasoning: {verdict.reasoning}"
        ),
    )
