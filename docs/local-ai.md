# Stratum Intelligence: one shared server for every organization

A platform administrator can connect one private inference server, such as Ollama, an OpenAI-compatible server or Open WebUI, and let sites opt in one at a time. It replaces the per-organization connection described in [recommendations.md](recommendations.md#ai-review-optional). **The AI only advises.** Nothing it returns is applied, turned into a change plan or run on a device.

Once a shared server is saved, it owns AI for the whole installation. The older per-organization connections stay in the database but are no longer used, and Stratum never falls back to them, also after **Disconnect**.

## Setting it up

1. Run one model server that Stratum's API and worker hosts can reach, including any failover hosts. Keep it out of the public console tunnel. Sites need no agent and no inbound connection.
2. Use HTTPS with a trusted certificate where you can. Under **Settings → Stratum Intelligence** a platform administrator can paste a private CA certificate and an optional API key. Plain HTTP works for isolated tests but sends prompts and keys in clear text.
3. Choose the provider and enter the server URL. Only private addresses are accepted: 10/8, 172.16/12, 192.168/16, IPv6 ULA (fc00::/7) and loopback (127/8, ::1). Loopback is allowed because Ollama listens only on 127.0.0.1 by default. It is useful when Stratum runs as a Windows service or directly on the same host. Inside a container, loopback reaches only that container. **Discover models** lists the server's models, or type one. **Test model** sends a short synthetic message and shows the time taken. Neither sends any site data.
4. **Save connection.** The first save turns AI off at every site, with their schedules and configuration sharing. Changing the provider or the server URL does the same. Site administrators then opt in again.
5. To turn AI on for a site, use the site's **Stratum Intelligence** button under **Sites**, or **Recommendations → AI review → Settings**. Start with on-demand reports and leave backup sharing off. Daily and weekly schedules use UTC and run the full site review.
6. Under **Recommendations → AI review**, pick a report and press **Preview** to download the JSON it would send, then **Run now**. The preview contains sensitive data. The report itself uses fresh data when it runs.

**Pause for all sites** stops new requests and keeps schedules. Requests already sent can still finish. Saving the connection again resumes it. **Disconnect** removes the saved credentials and turns off every site.

On the model server, turn off external providers, cloud fallback and server-side tools, block its internet access, and check how long it keeps prompts. For Ollama, set `OLLAMA_NO_CLOUD=1` on the service and restart it. Stratum refuses model names ending in `-cloud` or `:cloud`. Stratum checks only the server it talks to: it cannot tell whether that server forwards data. Treat the server as a data processor trusted by every organization that uses it.

## Providers

| Provider | Model list | Chat |
|---|---|---|
| Ollama | `GET /api/tags` | `POST /api/chat` |
| OpenAI-compatible (vLLM, LM Studio, llama.cpp server) | `GET /v1/models` | `POST /v1/chat/completions` |
| Open WebUI | `GET /api/models` | `POST /api/chat/completions` |

## Reports

| Report | Sends |
|---|---|
| Site review | Findings, devices, links, issues, log counts and the top suspicious clients. Sanitized backups only when the site allows them. |
| Incident brief | Device status, 7 days of issues and syslog counts. Never backups. |
| Port capacity | Device and port state, speed and sampled traffic. Never backups. |
| Suspicious clients | The site's suspicious-client findings (see [suspicious-clients.md](suspicious-clients.md)). |

Each report covers one site. Reports are stored encrypted with the other AI reports. Every report records the server revision it was requested under. If the server is changed, paused or disconnected, or the site's permissions change before the report runs, the report fails rather than sending data under the old consent.

## Limits and safeguards

- Requests go to the address checked when the request is made, with the original host name for TLS. No proxy from the environment and no redirects.
- Each process makes at most 4 calls at once. Request and response bodies are limited to 2 MiB, and answers to 40,000 characters. `<think>` blocks are removed. The limit is per process, so test the combined load before scheduling many sites.
- There is no generic prompt route, URL proxy or tool use. New AI tasks go through `lan_ai.complete` with their own inputs, preview, tenant and site checks and tests.
- Saving, testing, pausing and disconnecting are in the audit log, without the key.

## API

| Method and path | Who | Purpose |
|---|---|---|
| `GET /settings/local-ai` | Platform admins | Connection (without the key), enabled site count. |
| `POST /settings/local-ai/discover` | Platform admins | `{url, api, api_key?, ca?, timeout, revision}`: list models. |
| `POST /settings/local-ai/test` | Platform admins | Same with `model`: send a synthetic message. |
| `POST /settings/local-ai/save` | Platform admins | Save the server. Resets sites when the provider or URL changes. |
| `POST /settings/local-ai/pause` | Platform admins | `{paused, revision}`. |
| `POST /settings/local-ai/remove` | Platform admins | `{revision}`: disconnect and turn off every site. |
| `POST /recommendations/ai/sites` | Site admins | Adds `revision`: the server revision the admin agreed to. |
| `GET /recommendations/ai/preview?site=&task=` | Site admins | `task` is `review`, `incident` or `capacity`. |
| `POST /recommendations/ai/reviews` | Site admins | `{site, task}`. |

`revision` stops a stale form from saving against a server that changed in the meantime. A mismatch returns 409.

## Data

Migration `057.sql` adds the `lan_ai` table (one row: URL, provider, model, encrypted key, CA, timeout, enabled, revision) and `ai_reports.task` and `ai_reports.lan_revision`.
