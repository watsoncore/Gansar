# Gansar Agent API

Install the `api` extra from the source directory. The regular Gansar CLI and the local investigator API share the upstream collectors and analysis code.

```powershell
python -m pip install ".[api]"
gansar-api
Invoke-RestMethod http://127.0.0.1:8765/v2/capabilities
```

The server binds to loopback by default. Configuration uses `GANSAR_API_HOST`, `GANSAR_API_PORT` and the existing Gansar variables for blockchain providers. The HTML OpenAPI viewer is available at `/docs`, and the OpenAPI definition at `/openapi.json`.

| Method and path | Purpose |
|---|---|
| `GET /health` | Readiness of the process |
| `GET /v2/capabilities` | Discover the networks, views and operation IDs present on this API |
| `POST /v2/investigations` | Collect a bounded, reusable report from the native analyzer |
| `GET /v2/investigations/{snapshot_id}` | Read report status, source outcomes and section sizes |
| `GET /v2/investigations/{snapshot_id}/sections/{section}` | Page through balances, transactions, holdings, timeline, counterparties, labels, contracts, paths or source-linked graph edges |
| `POST /v2/ens/resolve` | Resolve a forward Ethereum ENS record via the native resolver |
| `POST /v2/ton/nft` | Collect bounded ownership evidence for one TON NFT item |

Supported networks are Bitcoin, Dogecoin, Ethereum, BNB Smart Chain, Polygon, Tron, TON, Solana, Arbitrum, Optimism and Avalanche. Provider coverage varies by network, source entitlement, and upstream health.

```powershell
$body = @{address = '0x0000000000000000000000000000000000000000'; chains = @('eth'); max_transactions = 10} | ConvertTo-Json
$run = Invoke-RestMethod http://127.0.0.1:8765/v2/investigations -Method Post -ContentType application/json -Body $body
Invoke-RestMethod "http://127.0.0.1:8765/v2/investigations/$($run.id)/sections/transactions?limit=5&direction=in"
```

Snapshots are bounded in-memory projections of one collection and expire after 15 minutes. Keep a single Uvicorn worker to preserve snapshot lookup between requests. Read sections with `limit`, `offset` and optional `chain`. Transaction sections also accept `direction` and `asset`. Views contain source-linked fields, with upstream state available in the report. Completeness describes the configured collection window and excludes any guarantee of complete chain history.

The package keeps `selectolax<1` for the desktop HTML parsers and `rich<15` for its console markup. The API uses the same package as the desktop command.

The standalone TON NFT route writes its internal checkpoint database to an isolated temporary directory for the duration of a request. Agent clients can store evidence and graph edges in a separate case ledger. Desktop exports, checkpoint resume, and bulk input use the existing Gansar CLI.
