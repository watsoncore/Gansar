# Gansar Agent API

Install the `api` extra from the source directory. The regular Gansar CLI and the local investigator API share the upstream collectors and analysis code.

```powershell
python -m pip install ".[api]"
python -m playwright install chromium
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
| `POST /v2/investigations/{snapshot_id}/resume` | Continue from the saved native report and create a child snapshot |
| `GET /v2/investigations/{snapshot_id}/export?format=html&language=en` | Download the Gansar report as HTML or PDF |
| `POST /v2/batches` | Queue up to eight address investigations and return a job ID |
| `GET /v2/batches/{batch_id}` | Read progress and the snapshot ID or error for each input |
| `POST /v2/ens/resolve` | Resolve a forward Ethereum ENS record via the native resolver |
| `POST /v2/ton/nft` | Collect bounded ownership evidence for one TON NFT item |

Supported networks are Bitcoin, Dogecoin, Ethereum, BNB Smart Chain, Polygon, Tron, TON, Solana, Arbitrum, Optimism and Avalanche. Provider coverage varies by network, source entitlement, and upstream health.

```powershell
$body = @{address = '0x0000000000000000000000000000000000000000'; chains = @('eth'); max_transactions = 10} | ConvertTo-Json
$run = Invoke-RestMethod http://127.0.0.1:8765/v2/investigations -Method Post -ContentType application/json -Body $body
Invoke-RestMethod "http://127.0.0.1:8765/v2/investigations/$($run.id)/sections/transactions?limit=5&direction=in"
```

Snapshots persist across server restarts in `GANSAR_API_STATE_DIR` (default `~/.gansar/api-snapshots`). The store accepts up to 24 snapshots, each up to 24 MB, with a 24-hour lookup window. Keep one Uvicorn worker. Batch job state lives in that worker, and completed snapshot IDs can be saved by the client. Two batches can run concurrently. Read sections with `limit`, `offset` and optional `chain`. Transactions also accept `direction` and `asset`.

A batch body wraps ordinary address queries in `{"investigations":[…]}`. Poll the job until `completed` and inspect each entry separately. Call resume with `{"max_transactions":100}` or `{}`. Read `parent_id` on the child to trace the saved collection. Use `format=pdf` for the printed report. A missing or failed Chromium renderer returns HTTP 503 with `pdf-renderer-unavailable`. The Chromium install command is required for PDF export.

The package keeps `selectolax<1` for the desktop HTML parsers and `rich<15` for its console markup. The API uses the same package as the desktop command.

The standalone TON NFT route writes its internal checkpoint database to an isolated temporary directory for the duration of a request. Its structured response is available directly to agents. Specialised NFT dossier files and the interactive desktop menu are available via the Gansar CLI.
