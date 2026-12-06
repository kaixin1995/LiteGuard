# LiteGuard panel themes

The current console includes light and dark modes. The browser persists the selection and sets `data-theme` on the document. `PANEL_THEME` and `PANEL_THEMES` expose legacy metadata; the current console does not automatically load `/themes/<id>/theme.css` from those settings.

To customize the current console, change the source styles under `panel/ui/app/styles/`, import any new stylesheet in `panel/ui/app/globals.css`, and run `npm run build:web` from `panel/ui`. Deploy the rebuilt `panel/web` assets. `panel/ui/public/themes/` is available for static theme resources, not automatic activation.
## CSS Contract

Themes should override CSS custom properties and small component rules instead of replacing application structure. Keep selectors scoped to existing classes such as `.app-shell`, `.card`, `.topbar`, `.sidebar-shell`, `.data-table`, and chart classes. Do not hide security-critical fields or inject external scripts.

The legacy theme contract is version `1`; verify which variables the current component consumes before overriding them:

| Variable | Purpose |
| --- | --- |
| `--theme-bg` | Application canvas background. |
| `--theme-bg-soft` | Secondary canvas and workspace background. |
| `--theme-surface` | Card, table, and control surfaces. |
| `--theme-surface-strong` | Raised or highlighted surfaces. |
| `--theme-text` | Primary text. |
| `--theme-muted` | Secondary text. |
| `--theme-border` | Standard borders. |
| `--theme-border-soft` | Subtle table and card separators. |
| `--theme-accent` | Primary action and selected state color. |
| `--theme-info` | Informational accent. |
| `--theme-success` | Healthy/confirmed state. |
| `--theme-warning` | Warning/degraded state. |
| `--theme-danger` | Critical/offline state. |
| `--theme-discovery` | Secondary accent used for traffic/discovery visuals. |
| `--theme-sidebar-bg` | Sidebar background, including gradients if needed. |
| `--theme-sidebar-text` | Sidebar text color. |

Example:

```css
:root[data-theme="clean"] {
  --theme-bg: #f7f9fc;
  --theme-bg-soft: #eef3f8;
  --theme-surface: #ffffff;
  --theme-text: #101828;
  --theme-muted: #5b677a;
  --theme-border: #d8e1ec;
  --theme-accent: #1769e0;
  --theme-success: #087f5b;
  --theme-warning: #b7791f;
  --theme-danger: #c92a2a;
  --theme-sidebar-bg: linear-gradient(180deg, #0b1726, #0f2035);
  --theme-sidebar-text: #edf4ff;
}
```

Keep component overrides small and reversible. A theme may adjust density or borders, but it should not change DOM assumptions, table column visibility, authentication UI, or security review controls.
