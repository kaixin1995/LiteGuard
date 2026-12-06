# Contributing

Thanks for helping improve LiteGuard.

## Development

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Rule Contributions

Rules must:

- be defensive;
- have a stable `rule_id`;
- produce a unified `Finding`;
- include evidence and recommendations;
- choose severity conservatively;
- respect allowlists where relevant;
- avoid destructive actions.

## Notifier Contributions

Notifier implementations must:

- implement the shared `Notifier` trait;
- avoid logging tokens, passwords, or secrets;
- return structured errors for missing configuration;
- use the standard finding renderer unless a provider requires a specific format.

## Code Style

- Keep modules focused and cohesive.
- Prefer existing project patterns.
- Avoid hardcoded machine-specific paths.
- Do not add attack, brute-force, stealth, or third-party scanning capabilities.

For panel contract or UI changes, run `node scripts/generate-panel-contract.mjs --check` at the repository root and `npm ci && npm run typecheck && npm run build:web` in `panel/ui`. Update both language versions of affected user guides. Do not hand-edit generated `panel/web` bundles.
