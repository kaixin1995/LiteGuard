# LiteGuard privacy

[简体中文](privacy.zh-CN.md)

LiteGuard is local-first. The Agent stores event summaries, findings, baselines and scan state in local SQLite. It does not upload whole logs or file bodies. Notifications, optional intelligence services and panel telemetry are separate data flows.

- **Node telemetry:** An Agent can send summaries after v1 configuration or v2 enrollment. Strict privacy mode trims paths, command lines, raw evidence and sensitive network fields. The protocol still uses a node identity, and security events or response records can retain source addresses. Use nonsensitive display names, not IP addresses, instance IDs or secrets.
- **Panel:** Access is private by default and scoped by role and node. If public access is enabled, selected views may disclose external attack source addresses and geographic or ASN metadata. Proxies, access logs and firewalls can also retain connection addresses.
- **External providers:** Notification channels receive the content sent to them. Optional node geolocation, online GeoIP, intelligence lookups and external AI can expose public addresses, lookup identifiers or selected event and host context. Review the data sent and the provider's retention settings before enabling these features.
- **Secrets and backups:** Protect node credentials, the panel master key, model API keys, notification credentials and SQLite backups. Keep them out of Git, and store database backups separately from their decryption key.
