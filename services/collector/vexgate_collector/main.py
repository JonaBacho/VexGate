"""Federated collector entrypoint.

Runs at customer sites where the Wazuh instance and Git repos are not
reachable from the central control-plane. Only outbound HTTPS to the
control-plane is required.
"""

import asyncio
import contextlib
import logging
import os
from datetime import UTC, datetime

import click
import httpx

from vexgate_core.config import load_config
from vexgate_core.models.vuln import WazuhVulnBatch

logger = logging.getLogger(__name__)

CONTROL_PLANE_URL = os.environ.get("CONTROL_PLANE_URL", "")
COLLECTOR_TOKEN = os.environ.get("COLLECTOR_TOKEN", "")
HEARTBEAT_INTERVAL = int(os.environ.get("HEARTBEAT_INTERVAL", "60"))


async def push_vuln_batch(batch: WazuhVulnBatch, client: httpx.AsyncClient) -> bool:
    """Push a vulnerability batch to the control-plane via HTTPS."""
    if not CONTROL_PLANE_URL:
        logger.warning("CONTROL_PLANE_URL not set — running in standalone mode")
        return False
    try:
        resp = await client.post(
            f"{CONTROL_PLANE_URL}/api/v1/collector/vulns",
            json=batch.model_dump(mode="json"),
            headers={"Authorization": f"Bearer {COLLECTOR_TOKEN}"},
            timeout=30,
        )
        resp.raise_for_status()
        return True
    except httpx.HTTPError as e:
        logger.error("Failed to push vuln batch: %s", e)
        return False


async def run_collection_loop(config_path: str) -> None:
    """Main collection loop — runs indefinitely."""
    config = load_config(config_path)

    async with httpx.AsyncClient(verify=True) as client:
        while True:
            logger.info("Starting collection cycle at %s", datetime.now(UTC).isoformat())

            for tenant in config.tenants:
                if not tenant.enabled:
                    continue

                for wazuh_cfg in tenant.wazuh_instances:
                    try:
                        from vexgate_mcp_wazuh.client import WazuhClient

                        wazuh = WazuhClient(wazuh_cfg)
                        agents = await wazuh.list_agents()

                        for agent in agents:
                            vulns = await wazuh.get_agent_vulns(agent.id)
                            if not vulns:
                                continue

                            batch = WazuhVulnBatch(
                                wazuh_instance_id=wazuh_cfg.id,
                                agent=agent,
                                vulnerabilities=vulns,
                                total_affected=len(vulns),
                            )
                            await push_vuln_batch(batch, client)
                            logger.info(
                                "Pushed %d vulns for agent %s (tenant=%s)",
                                len(vulns),
                                agent.name,
                                tenant.id,
                            )

                    except Exception as e:
                        logger.error(
                            "Collection error for %s/%s: %s",
                            tenant.id,
                            wazuh_cfg.id,
                            e,
                        )

            # Heartbeat
            if CONTROL_PLANE_URL:
                with contextlib.suppress(httpx.HTTPError):
                    await client.post(
                        f"{CONTROL_PLANE_URL}/api/v1/collector/heartbeat",
                        json={"timestamp": datetime.now(UTC).isoformat()},
                        headers={"Authorization": f"Bearer {COLLECTOR_TOKEN}"},
                        timeout=10,
                    )

            logger.info("Collection cycle complete, sleeping %ds", HEARTBEAT_INTERVAL)
            await asyncio.sleep(HEARTBEAT_INTERVAL)


@click.command()
@click.option("--config", default="config/example.config.yaml", help="Config file path")
@click.option("--once", is_flag=True, help="Run one collection cycle and exit")
def cli(config: str, once: bool) -> None:
    """VexGate Federated Collector."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if once:
        asyncio.run(run_collection_loop(config))
    else:
        asyncio.run(run_collection_loop(config))
