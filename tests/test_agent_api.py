import asyncio
import unittest
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import get_args
from unittest.mock import AsyncMock, patch

import httpx

if find_spec("fastapi") is None:
    raise unittest.SkipTest("Install the [api] extra for agent API tests")

from app import agent_api
from app.models.report import AddressReport, Balance, Chain, SourceHealth, Transaction
from app.ton_nft.models import NFTAsset, NFTIntelligenceReport

ADDRESS = "0x" + "1" * 40


class AgentApiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.store_patch = patch.object(
            agent_api, "store", agent_api.InvestigationStore()
        )
        self.store_patch.start()
        self.addCleanup(self.store_patch.stop)
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=agent_api.api),
            base_url="http://test",
        )
        self.addAsyncCleanup(self.client.aclose)

    async def test_capabilities_match_native_router_and_chain_type(self):
        response = await self.client.get("/v2/capabilities")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["chains"], list(get_args(Chain)))
        schema = (await self.client.get("/openapi.json")).json()
        self.assertEqual(
            set(response.json()["operations"]),
            {
                entry["operationId"]
                for path, methods in schema["paths"].items()
                if path.startswith("/v2")
                for entry in methods.values()
            },
        )

    async def test_snapshot_multichain_and_filters(self):
        report = AddressReport(
            target_address=ADDRESS,
            detected_chains=["eth", "polygon"],
            balances=[
                Balance(
                    chain="eth",
                    address=ADDRESS,
                    asset="ETH",
                    amount=0,
                    source="fixture",
                )
            ],
            transactions=[
                Transaction(
                    chain=chain,
                    tx_hash="0x" + digit * 64,
                    direction=direction,
                    asset=asset,
                    source="fixture",
                    raw={"api_key": "do-not-export"},
                )
                for chain, digit, direction, asset in (
                    ("eth", "a", "in", "ETH"),
                    ("polygon", "b", "in", "POL"),
                    ("eth", "c", "out", "ETH"),
                )
            ],
            source_health=[SourceHealth(source="fixture", status="ok")],
        )
        with patch.object(
            agent_api, "analyze_address", new=AsyncMock(return_value=(report, {}))
        ) as collect:
            response = await self.client.post(
                "/v2/investigations",
                json={
                    "address": ADDRESS,
                    "chains": ["eth", "polygon"],
                    "max_transactions": 5,
                },
            )
        self.assertEqual(response.status_code, 201)
        collect.assert_awaited_once()
        self.assertEqual(
            collect.await_args.kwargs["selected_chains"], ["eth", "polygon"]
        )
        root = response.json()
        self.assertEqual(root["status"], "complete")
        self.assertEqual(root["sections"]["balances"], 1)
        path = f"/v2/investigations/{root['id']}"
        page = await self.client.get(
            f"{path}/sections/transactions?direction=in&limit=1"
        )
        self.assertEqual(page.json()["next_offset"], 1)
        self.assertEqual(page.json()["total"], 2)
        self.assertNotIn("do-not-export", page.text)
        next_page = await self.client.get(
            f"{path}/sections/transactions?direction=in&offset=1&limit=1",
        )
        self.assertEqual(next_page.json()["rows"][0]["chain"], "polygon")
        self.assertIsNone(next_page.json()["next_offset"])
        filtered = await self.client.get(
            f"{path}/sections/transactions?chain=eth&asset=eth"
        )
        self.assertEqual(filtered.json()["total"], 2)
        self.assertEqual(
            (await self.client.get(f"{path}/sections/labels?direction=in")).json(),
            {"code": "unsupported-section-filter"},
        )
        self.assertEqual((await self.client.get(path)).json(), root)

    async def test_checksum_gate_and_sanitized_failure(self):
        with patch.object(
            agent_api, "analyze_address", new=AsyncMock(side_effect=OSError("secret"))
        ) as call:
            invalid = await self.client.post(
                "/v2/investigations",
                json={
                    "address": ADDRESS,
                    "chains": ["btc"],
                },
            )
            self.assertEqual(invalid.json(), {"code": "invalid-address-for-chains"})
            call.assert_not_awaited()
            failed = await self.client.post(
                "/v2/investigations",
                json={
                    "address": ADDRESS,
                    "chains": ["eth"],
                },
            )
        self.assertEqual(failed.status_code, 502)
        self.assertEqual(failed.json(), {"code": "collection-failed"})

    async def test_graph_keeps_provenance(self):
        report = AddressReport(target_address=ADDRESS)
        rows = agent_api.project_report(
            report,
            {
                "edges": [
                    {
                        "from": "a",
                        "to": "b",
                        "chain": "eth",
                        "type": "sent",
                        "source": "fixture",
                        "evidence_url": "https://etherscan.io/tx/ab?api_key=keep-private",
                    },
                    {
                        "from": "b",
                        "to": "c",
                        "chain": "eth",
                        "type": "similar",
                        "source": "fixture",
                    },
                ]
            },
            ["eth"],
        )
        self.assertEqual(len(rows[agent_api.Section.GRAPH]), 1)
        self.assertNotIn("keep-private", rows[agent_api.Section.GRAPH][0].url)

    async def test_transaction_projection_enforces_the_requested_limit(self):
        source = AddressReport(
            target_address=ADDRESS,
            detected_chains=["eth"],
            transactions=[
                Transaction(chain="eth", tx_hash=str(index) * 64, source="fixture")
                for index in (1, 2, 3)
            ],
            source_health=[SourceHealth(source="fixture", status="ok")],
        )
        with patch.object(
            agent_api, "analyze_address", new=AsyncMock(return_value=(source, {}))
        ):
            result = await self.client.post(
                "/v2/investigations",
                json={
                    "address": ADDRESS,
                    "chains": ["eth"],
                    "max_transactions": 2,
                },
            )
        self.assertEqual(result.json()["sections"]["transactions"], 2)
        self.assertEqual(result.json()["status"], "partial")

    async def test_timeout_keeps_a_native_collection_checkpoint(self):
        source = AddressReport(
            target_address=ADDRESS,
            detected_chains=["eth"],
            balances=[
                Balance(
                    chain="eth",
                    address=ADDRESS,
                    asset="ETH",
                    amount=0,
                    source="fixture",
                )
            ],
        )

        async def collector(_address, **kwargs):
            kwargs["on_collected"](source)
            raise TimeoutError

        with patch.object(agent_api, "analyze_address", new=collector):
            result = await self.client.post(
                "/v2/investigations",
                json={
                    "address": ADDRESS,
                    "chains": ["eth"],
                },
            )
        self.assertEqual(result.json()["sections"]["balances"], 1)
        self.assertEqual(result.json()["status"], "partial")

    async def test_ens_uses_forward_verification(self):
        upstream = AddressReport(
            target_address=ADDRESS,
            ens_name="example.eth",
            ens_resolved_address=ADDRESS,
            ens_profile={"forward_verified": True},
        )
        with patch.object(
            agent_api.EthereumEnsSource,
            "resolve_name",
            new=AsyncMock(return_value=upstream),
        ):
            good = await self.client.post(
                "/v2/ens/resolve", json={"name": "example.eth"}
            )
        self.assertEqual(good.json()["address"], ADDRESS)
        self.assertEqual(good.json()["status"], "verified")

    async def test_missing_snapshot(self):
        response = await self.client.get("/v2/investigations/" + "0" * 32)
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json(), {"code": "snapshot-not-found"})

    async def test_batch_keeps_success_after_address_error(self):
        report = AddressReport(target_address=ADDRESS, detected_chains=["eth"])
        with patch.object(
            agent_api, "analyze_address", new=AsyncMock(return_value=(report, {}))
        ):
            your_batch = await self.client.post(
                "/v2/batches",
                json={
                    "investigations": [
                        {"address": "invalid-address", "chains": ["eth"]},
                        {"address": ADDRESS, "chains": ["eth"]},
                    ]
                },
            )
            self.assertEqual(your_batch.status_code, 202)
            path = f"/v2/batches/{your_batch.json()['id']}"
            async with asyncio.timeout(3):
                while (batch := (await self.client.get(path)).json())[
                    "status"
                ] != "completed":
                    await asyncio.sleep(0.01)
        first, second = batch["entries"]
        self.assertEqual(
            (first["status"], first["code"]), ("error", "invalid-address-for-chains")
        )
        self.assertEqual(second["status"], "completed")
        self.assertEqual(
            (
                await self.client.get(f"/v2/investigations/{second['snapshot_id']}")
            ).status_code,
            200,
        )

    async def test_saved_snapshot_can_be_resumed_and_exported_by_new_store(self):
        report = AddressReport(
            target_address=ADDRESS,
            detected_chains=["eth"],
            balances=[
                Balance(
                    chain="eth",
                    address=ADDRESS,
                    asset="ETH",
                    amount=1,
                    source="ethereum_rpc",
                    raw={"wei": 1000000000000000123},
                )
            ],
        )
        with TemporaryDirectory() as directory:
            path = Path(directory)
            with (
                patch.object(agent_api, "store", agent_api.InvestigationStore(path)),
                patch.object(
                    agent_api,
                    "analyze_address",
                    new=AsyncMock(return_value=(report, {})),
                ),
            ):
                initial = await self.client.post(
                    "/v2/investigations", json={"address": ADDRESS, "chains": ["eth"]}
                )
            self.assertEqual(initial.status_code, 201)
            uri = f"/v2/investigations/{initial.json()['id']}"
            with (
                patch.object(agent_api, "store", agent_api.InvestigationStore(path)),
                patch.object(
                    agent_api,
                    "analyze_address",
                    new=AsyncMock(return_value=(report, {})),
                ) as collect,
                patch(
                    "app.exporters.html_exporter._background_config"
                ) as local_background,
                patch("app.exporters.html_exporter._logo_config") as local_logo,
            ):
                restored = await self.client.get(f"{uri}/sections/balances")
                resumed = await self.client.post(
                    f"{uri}/resume", json={"max_transactions": 5}
                )
                exported = await self.client.get(
                    f"{uri}/export?format=html&language=en"
                )
            self.assertEqual(restored.json()["total"], 1)
            self.assertEqual(
                restored.json()["rows"][0]["details"]["amount"], "1.000000000000000123"
            )
            self.assertEqual(resumed.status_code, 201)
            self.assertEqual(resumed.json()["parent_id"], initial.json()["id"])
            self.assertNotEqual(resumed.json()["id"], initial.json()["id"])
            options = collect.await_args.kwargs
            self.assertEqual(options["initial_report"].target_address, ADDRESS)
            self.assertTrue(options["incremental"] and options["continuous"])
            self.assertEqual(exported.status_code, 200)
            self.assertTrue(exported.headers["content-type"].startswith("text/html"))
            self.assertIn(ADDRESS, exported.text)
            local_background.assert_not_called()
            local_logo.assert_not_called()

    async def test_nft_owner_is_released_only_after_native_verification(self):
        nft = "0:" + "1" * 64
        wallet = "0:" + "2" * 64
        report = NFTIntelligenceReport(
            investigation_id="test", query=nft, status="completed"
        )
        report.assets = [
            NFTAsset(
                asset_id=nft,
                address=nft,
                standard_status="verified_onchain",
                current_owner=wallet,
                current_owner_status="provider_reported",
            )
        ]
        with patch.object(
            agent_api, "investigate_ton_nft", new=AsyncMock(return_value=report)
        ):
            unverified = await self.client.post("/v2/ton/nft", json={"address": nft})
            report.assets[0].current_owner_status = "verified_onchain"
            verified = await self.client.post("/v2/ton/nft", json={"address": nft})
        self.assertEqual(unverified.json()["owners"], [])
        self.assertEqual(verified.json()["owners"], [wallet])
