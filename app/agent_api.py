"""Read-only, source-linked views of Gansar investigations."""

from __future__ import annotations

import asyncio
import os
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from tempfile import TemporaryDirectory
from typing import Annotated, Literal, get_args
from urllib.parse import quote, urlsplit
from uuid import uuid4

from fastapi import APIRouter, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, JsonValue, StringConstraints

from app.aggregator.analyzer import analyze_address
from app.attribution.normalize import canonical_address
from app.models.report import AddressReport, Chain, SourceHealth
from app.sources.ethereum_ens import EthereumEnsSource
from app.sources.ton_public_pages import TonviewerPublicSource
from app.ton_nft.models import InvestigationBudget
from app.ton_nft.service import investigate_ton_nft
from app.utils.detect import detect_candidates
from app.utils.security import sanitize_url

Direction = Literal["in", "out", "self", "unknown"]
SnapshotID = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{32}$")]
AddressText = Annotated[str, StringConstraints(min_length=8, max_length=128)]
EXPLORERS = {
    "btc": ("https://mempool.space", "address", "tx"),
    "doge": ("https://blockchair.com/dogecoin", "address", "transaction"),
    "eth": ("https://etherscan.io", "address", "tx"),
    "bsc": ("https://bscscan.com", "address", "tx"),
    "polygon": ("https://polygonscan.com", "address", "tx"),
    "arbitrum": ("https://arbiscan.io", "address", "tx"),
    "optimism": ("https://optimistic.etherscan.io", "address", "tx"),
    "avalanche": ("https://snowtrace.io", "address", "tx"),
    "tron": ("https://tronscan.org/#", "address", "transaction"),
    "ton": ("https://tonviewer.com", "", "transaction"),
    "solana": ("https://solscan.io", "account", "tx"),
}
COLLECTION_SECONDS = 24
SNAPSHOT_TTL = 15 * 60
MAX_SNAPSHOTS = 24


class APIModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Section(StrEnum):
    BALANCES = "balances"
    TRANSACTIONS = "transactions"
    HOLDINGS = "holdings"
    TIMELINE = "timeline"
    COUNTERPARTIES = "counterparties"
    LABELS = "labels"
    CONTRACTS = "contracts"
    PATHS = "paths"
    GRAPH = "graph"


class AddressQuery(APIModel):
    address: AddressText
    chains: list[Chain] = Field(default_factory=list, max_length=len(get_args(Chain)))
    max_transactions: int = Field(default=100, ge=1, le=250)


class ENSQuery(APIModel):
    name: Annotated[str, StringConstraints(min_length=5, max_length=255)]


class NFTQuery(APIModel):
    address: AddressText


class EvidenceRow(APIModel):
    key: str
    kind: str
    chain: Chain
    value: str
    source: str
    url: str
    timestamp: datetime | None = None
    details: dict[str, JsonValue] = Field(default_factory=dict)


class ProviderState(APIModel):
    source: str
    status: str


class Investigation(APIModel):
    id: SnapshotID
    address: str
    chains: list[Chain]
    status: Literal["complete", "partial", "empty", "unavailable"]
    collected_at: datetime
    sections: dict[Section, int]
    sources: list[ProviderState]


class SectionPage(APIModel):
    investigation: Investigation
    section: Section
    rows: list[EvidenceRow]
    total: int
    offset: int
    next_offset: int | None


class Capabilities(APIModel):
    chains: list[Chain]
    sections: list[Section]
    operations: list[str]
    max_transactions: int
    snapshot_ttl_seconds: int


class ENSResult(APIModel):
    name: str
    address: str | None
    source_url: str
    status: Literal["verified", "unresolved", "partial"]


class NFTResult(APIModel):
    address: str
    status: Literal["verified", "unresolved", "partial"]
    owners: list[str]
    events: list[EvidenceRow]
    source_url: str


class APIError(APIModel):
    code: str


class InvestigationError(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class Snapshot:
    report: Investigation
    rows: dict[Section, list[EvidenceRow]]
    expires: float


def _link(chain: Chain, value: str, *, transaction: bool = False) -> str:
    base, address_path, tx_path = EXPLORERS[chain]
    path = tx_path if transaction else address_path
    return "/".join([base, *([path] if path else []), quote(value, safe=":")])


def _source_url(value: object, fallback: str) -> str:
    if not isinstance(value, str) or not value.startswith("https://"):
        return fallback
    try:
        clean = sanitize_url(value)[:1000]
        parts = urlsplit(clean)
    except ValueError:
        return fallback
    if (
        not parts.hostname
        or parts.username is not None
        or any(c.isspace() for c in clean)
    ):
        return fallback
    return clean


def _row(
    kind: str,
    chain: Chain,
    value: str,
    source: str,
    *,
    link: str | None = None,
    url: str | None = None,
    key: str | None = None,
    timestamp: datetime | None = None,
    details: dict | None = None,
) -> EvidenceRow:
    return EvidenceRow(
        kind=kind,
        chain=chain,
        value=value[:200],
        key=(key or value)[:240],
        source=source[:120],
        url=_source_url(url, link or _link(chain, value)),
        timestamp=timestamp,
        details=details or {},
    )


def _amount(item) -> str | None:
    datum = getattr(item, "amount_decimal", None)
    if datum is None:
        datum = item.amount
    return str(datum) if datum is not None else None


def _graph_rows(graph: dict) -> list[EvidenceRow]:
    result = []
    for edge in graph.get("edges", []):
        chain = edge.get("chain")
        proof = edge.get("evidence_url")
        source = edge.get("source")
        left, right, relation = edge.get("from"), edge.get("to"), edge.get("type")
        if (
            chain not in EXPLORERS
            or not source
            or not left
            or not right
            or not relation
            or not isinstance(proof, str)
            or not proof.startswith("https://")
        ):
            continue
        result.append(
            _row(
                "graph-edge",
                chain,
                right,
                source,
                url=proof,
                key=f"{left}|{relation}|{right}|{edge.get('tx_hash') or ''}",
                details={
                    "from": left[:180],
                    "to": right[:180],
                    "relation": relation[:80],
                    "confidence": edge.get("confidence"),
                },
            )
        )
        if len(result) == 250:
            break
    return result


def project_report(
    report: AddressReport,
    graph: dict,
    chains: list[Chain],
    *,
    max_transactions: int = 250,
) -> dict[Section, list[EvidenceRow]]:
    target = report.target_address
    first = chains[0]
    timeline = report.wallet_timeline
    rows: dict[Section, list[EvidenceRow]] = {
        Section.BALANCES: [
            _row(
                "balance",
                item.chain,
                item.address,
                item.source,
                url=item.url,
                key=f"{item.address}:{item.asset}",
                details={"asset": item.asset, "amount": _amount(item)},
            )
            for item in report.balances[:100]
        ],
        Section.TRANSACTIONS: [
            _row(
                "transaction",
                item.chain,
                item.tx_hash,
                item.source,
                url=item.url,
                link=_link(item.chain, item.tx_hash, transaction=True),
                key=item.event_id or item.tx_hash,
                timestamp=item.timestamp,
                details={
                    "asset": item.asset,
                    "amount": _amount(item),
                    "direction": item.direction,
                    "from_address": item.from_address,
                    "to_address": item.to_address,
                    "confirmations": item.confirmations,
                    "success": item.success,
                },
            )
            for item in report.transactions[:max_transactions]
        ],
        Section.HOLDINGS: [
            _row(
                "holding",
                item.chain,
                item.contract or item.address,
                item.source,
                url=item.url,
                link=_link(item.chain, item.address),
                key=f"{item.address}:{item.contract}:{item.symbol}",
                details={
                    "symbol": item.symbol,
                    "name": item.name,
                    "amount": _amount(item),
                    "holding_status": item.holding_status,
                    "contract": item.contract,
                },
            )
            for item in report.tokens[:200]
        ],
        Section.TIMELINE: [
            _row(
                "timeline",
                first,
                target,
                "gansar.wallet_timeline",
                timestamp=timeline.last_activity,
                details={
                    "first_activity": timeline.first_activity.isoformat()
                    if timeline.first_activity
                    else None,
                    "last_activity": timeline.last_activity.isoformat()
                    if timeline.last_activity
                    else None,
                    "active_days": timeline.active_days,
                    "inactivity_periods": [
                        item.model_dump(mode="json")
                        for item in timeline.inactivity_periods[:25]
                    ],
                    "bursts": [
                        item.model_dump(mode="json") for item in timeline.bursts[:25]
                    ],
                },
            )
        ]
        if timeline.first_activity is not None
        else [],
        Section.COUNTERPARTIES: [
            _row(
                "counterparty",
                item.chain,
                item.address,
                "gansar.counterparties",
                timestamp=item.last_seen,
                details={
                    "tx_count": item.tx_count,
                    "amounts_by_asset": {
                        asset: {
                            direction: str(amount)
                            for direction, amount in amounts.items()
                        }
                        for asset, amounts in list(item.amounts_by_asset.items())[:20]
                    },
                },
            )
            for item in report.counterparties[:200]
        ],
        Section.LABELS: [
            _row(
                "label",
                item.chain,
                item.address,
                item.source,
                url=item.raw.get("url") or item.raw.get("evidence_url"),
                key=f"{item.address}:{item.label}",
                details={"label": item.label[:320], "confidence": item.confidence},
            )
            for item in report.labels[:100]
        ],
        Section.PATHS: [
            _row(
                "activity-path",
                first,
                target,
                item.source,
                url=item.evidence_url,
                key=f"{item.chain_type}:{item.title}",
                details={
                    "type": item.chain_type,
                    "title": item.title[:200],
                    "addresses": [value[:160] for value in item.addresses[:12]],
                    "confidence": item.confidence,
                    "tx_hashes": item.tx_hashes[:12],
                },
            )
            for item in report.activity_chains[:100]
        ],
        Section.CONTRACTS: [],
        Section.GRAPH: _graph_rows(graph),
    }
    for item in report.contract_observations[:80]:
        chain = item.get("blockchain") or item.get("chain")
        address = item.get("address")
        source = item.get("source")
        if chain in EXPLORERS and address and source:
            rows[Section.CONTRACTS].append(
                _row(
                    "contract",
                    chain,
                    address,
                    source,
                    url=item.get("url") or item.get("evidence_url"),
                    details={
                        key: item[key]
                        for key in (
                            "verified",
                            "name",
                            "proxy",
                            "confirmation",
                            "status",
                            "code_hash",
                            "upstream",
                        )
                        if key in item and isinstance(item[key], (str, bool, int))
                    },
                )
            )
    return rows


def _target(query: AddressQuery) -> tuple[str, list[Chain]]:
    chains = list(dict.fromkeys(query.chains or detect_candidates(query.address)))
    resolved = [canonical_address(chain, query.address) for chain in chains]
    if not resolved or None in resolved or len(set(resolved)) != 1:
        raise InvestigationError(422, "invalid-address-for-chains")
    return resolved[0], chains


def _status(report: AddressReport, rows: dict[Section, list[EvidenceRow]]) -> str:
    successful = any(item.status in {"ok", "empty"} for item in report.source_health)
    if not any(rows.values()):
        return "empty" if successful else "unavailable"
    if (
        report.errors
        or report.warnings
        or any(
            item.status
            in {"partial", "error", "timeout", "rate_limited", "unavailable"}
            for item in report.source_health
        )
    ):
        return "partial"
    return "complete"


class InvestigationStore:
    def __init__(self) -> None:
        self.items: OrderedDict[str, Snapshot] = OrderedDict()
        self.slots = asyncio.Semaphore(2)

    def get(self, snapshot_id: str) -> Snapshot:
        result = self.items.get(snapshot_id)
        if result is None or result.expires <= time.monotonic():
            self.items.pop(snapshot_id, None)
            raise InvestigationError(404, "snapshot-not-found")
        return result

    def save(self, snapshot: Snapshot) -> None:
        self.items[snapshot.report.id] = snapshot
        while len(self.items) > MAX_SNAPSHOTS:
            self.items.popitem(last=False)


store = InvestigationStore()
router = APIRouter(
    prefix="/v2",
    responses={status: {"model": APIError} for status in (404, 422, 429, 502, 504)},
)


async def _run_collection(function, *args, budget_seconds: float, **kwargs):
    try:
        await asyncio.wait_for(store.slots.acquire(), timeout=0.15)
    except TimeoutError:
        raise InvestigationError(429, "collection-busy") from None
    try:
        async with asyncio.timeout(budget_seconds):
            return await function(*args, **kwargs)
    except TimeoutError:
        raise InvestigationError(504, "collection-timeout") from None
    except (ValueError, OSError):
        raise InvestigationError(502, "collection-failed") from None
    finally:
        store.slots.release()


@router.get("/capabilities", operation_id="gansar_capabilities")
async def capabilities() -> Capabilities:
    return Capabilities(
        chains=list(get_args(Chain)),
        sections=list(Section),
        operations=[
            route.operation_id for route in router.routes if route.operation_id
        ],
        max_transactions=250,
        snapshot_ttl_seconds=SNAPSHOT_TTL,
    )


@router.post(
    "/investigations", status_code=201, operation_id="gansar_investigate_address"
)
async def investigate(query: AddressQuery) -> Investigation:
    address, chains = _target(query)
    checkpoint = None

    def save_checkpoint(report: AddressReport) -> None:
        nonlocal checkpoint
        checkpoint = report

    collection_seconds = 17 if chains == ["ton"] else COLLECTION_SECONDS
    try:
        report, graph = await _run_collection(
            analyze_address,
            address,
            selected_chains=chains,
            max_txs=query.max_transactions,
            timeout_seconds=6.0,
            budget_seconds=collection_seconds + 4,
            deadline=asyncio.get_running_loop().time() + collection_seconds,
            on_collected=save_checkpoint,
        )
    except InvestigationError as error:
        if error.code != "collection-timeout" or (
            checkpoint is None and chains != ["ton"]
        ):
            raise
        report = (
            checkpoint
            if checkpoint is not None
            else await _run_collection(
                TonviewerPublicSource(3).fetch,
                address,
                budget_seconds=6,
            )
        )
        report.source_health.append(
            SourceHealth(source="gansar_collection", status="timeout")
        )
        graph = {}
    rows = project_report(
        report, graph, chains, max_transactions=query.max_transactions
    )
    status = _status(report, rows)
    if status == "complete" and len(report.transactions) > query.max_transactions:
        status = "partial"
    root = Investigation(
        id=uuid4().hex,
        address=address,
        chains=chains,
        status=status,
        collected_at=datetime.now(UTC),
        sections={section: len(items) for section, items in rows.items()},
        sources=[
            ProviderState(source=item.source, status=item.status)
            for item in report.source_health[:100]
        ],
    )
    store.save(Snapshot(root, rows, time.monotonic() + SNAPSHOT_TTL))
    return root


@router.get("/investigations/{snapshot_id}", operation_id="gansar_investigation")
async def investigation(snapshot_id: SnapshotID) -> Investigation:
    return store.get(snapshot_id).report


@router.get(
    "/investigations/{snapshot_id}/sections/{section}",
    operation_id="gansar_investigation_section",
)
async def section_page(
    snapshot_id: SnapshotID,
    section: Section,
    offset: Annotated[int, Query(ge=0, le=250)] = 0,
    limit: Annotated[int, Query(ge=1, le=50)] = 10,
    chain: Chain | None = None,
    direction: Direction | None = None,
    asset: Annotated[str | None, Query(min_length=1, max_length=80)] = None,
) -> SectionPage:
    if (asset is not None or direction is not None) and section != Section.TRANSACTIONS:
        raise InvestigationError(422, "unsupported-section-filter")
    snapshot = store.get(snapshot_id)
    selected = [
        row
        for row in snapshot.rows[section]
        if (chain is None or row.chain == chain)
        and (direction is None or row.details.get("direction") == direction)
        and (
            asset is None
            or str(row.details.get("asset") or "").casefold() == asset.casefold()
        )
    ]
    end = offset + limit
    return SectionPage(
        investigation=snapshot.report,
        section=section,
        rows=selected[offset:end],
        total=len(selected),
        offset=offset,
        next_offset=end if end < len(selected) else None,
    )


@router.post("/ens/resolve", operation_id="gansar_resolve_ens")
async def resolve_ens(query: ENSQuery) -> ENSResult:
    raw = query.name
    if not raw.lower().endswith(".eth") or any(c in raw for c in "/?#:"):
        raise InvestigationError(422, "invalid-ens-name")
    result = await _run_collection(
        EthereumEnsSource(6).resolve_name, raw, budget_seconds=15
    )
    verified = result.ens_profile.get("forward_verified") is True
    address = (
        canonical_address("eth", result.ens_resolved_address) if verified else None
    )
    return ENSResult(
        name=result.ens_name or raw,
        address=address,
        source_url=f"https://app.ens.domains/{quote(raw, safe='.')}",
        status="verified"
        if address
        else ("partial" if result.errors or result.warnings else "unresolved"),
    )


@router.post("/ton/nft", operation_id="gansar_investigate_ton_nft")
async def ton_nft(query: NFTQuery) -> NFTResult:
    address = canonical_address("ton", query.address)
    if address is None:
        raise InvestigationError(422, "invalid-ton-address")
    with TemporaryDirectory(prefix="gansar-nft-api-") as directory:
        result = await _run_collection(
            investigate_ton_nft,
            address,
            scope="item",
            store_path=f"{directory}/investigations.sqlite3",
            budget=InvestigationBudget(
                max_requests=25,
                max_pages=2,
                max_items=8,
                max_events=25,
                max_seconds=22,
                request_timeout=5,
                retries=0,
            ),
            budget_seconds=26,
        )
    nft = next(
        (
            item
            for item in result.assets
            if canonical_address("ton", item.address) == address
            and item.standard_status == "verified_onchain"
        ),
        None,
    )
    owners = []
    events = []
    if nft is not None:
        owner = (
            canonical_address("ton", nft.current_owner)
            if nft.current_owner_status == "verified_onchain"
            else None
        )
        if owner:
            owners.append(owner)
        for item in result.evidence[:25]:
            if item.transaction_hash and item.url:
                events.append(
                    _row(
                        "nft-evidence",
                        "ton",
                        item.transaction_hash,
                        item.source,
                        url=item.url,
                        timestamp=item.collected_at,
                        key=item.evidence_id,
                        details={
                            "relation": item.relation,
                            "status": item.status.value,
                        },
                    )
                )
    return NFTResult(
        address=address,
        owners=owners,
        events=events,
        source_url=_link("ton", address),
        status="partial"
        if result.status in {"partial", "error"}
        else ("verified" if nft is not None else "unresolved"),
    )


async def handle_investigation_error(
    _: Request, error: InvestigationError
) -> JSONResponse:
    headers = {"Retry-After": "1"} if error.status == 429 else None
    return JSONResponse({"code": error.code}, status_code=error.status, headers=headers)


async def handle_validation_error(
    _: Request, _error: RequestValidationError
) -> JSONResponse:
    return JSONResponse({"code": "invalid-request"}, status_code=422)


api = FastAPI(title="Gansar Agent API", version="0.4.0")
api.add_exception_handler(InvestigationError, handle_investigation_error)
api.add_exception_handler(RequestValidationError, handle_validation_error)
api.include_router(router)


@api.get("/health", operation_id="gansar_health")
async def health() -> dict[str, str]:
    return {"status": "ready"}


def main() -> None:
    import uvicorn

    uvicorn.run(
        api,
        host=os.getenv("GANSAR_API_HOST", "127.0.0.1"),
        port=int(os.getenv("GANSAR_API_PORT", "8765")),
    )
