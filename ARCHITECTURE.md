# Decisions
FastAPI serves a same-origin console and OpenAPI. Use a small dependency-free JS client for the initial read-only workflows. PostgreSQL owns inventory, durable poll schedules and history. SQLite supports isolated developer runs. A conditional update leases each device to one async poller. Fence late results by token. Later introduce Timescale retention and Redis for notification fanout after measuring load.
The installation has a trusted platform operator. Resolve tenant membership and any site restriction for each API request. Scope SQL reads and mutations before returning inventory, samples or audit data. Site names are unique within an organization. Composite foreign keys tie devices to both a site and the organization's collector pool. Device addresses are unique within a pool. Shared workers, database credentials and encryption keys remain part of the trusted backend. See [administration](docs/administration.md) for the isolation model.

Only admins enroll addresses inside explicit management ranges. Encrypt device secrets separately from password hashes. Dispatch a leased device to its configured driver. No arbitrary CLI, discovery sweeps or device writes. Track capabilities by successful observation only.

Migration 003 moves platform validation to a lookup table so future vendor additions can preserve the device and sample tables. Wireless controllers share the device scope and poll queue. AP join records belong to the controller's latest snapshot. The worker stores only aggregate wireless counters in its history alongside device identity and poll status.

Migration 004 stores one encrypted report per joined AP. The worker joins association, radio, signal and channel measurements within a single controller poll. It replaces the reports in the same transaction as the device snapshot after verifying the lease. A separate endpoint scopes a single report by device, organization and site and masks client MAC addresses for viewers. Client identifiers are excluded from the main inventory and historical samples.

Separate future write workers with scoped identities, durable approvals and rollback gates.
