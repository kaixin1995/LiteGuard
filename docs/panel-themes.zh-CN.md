# LiteGuard 面板主题

当前控制台内置浅色与深色。浏览器保存选择，并设置文档的 `data-theme`。`PANEL_THEME` 和 `PANEL_THEMES` 仍提供兼容元数据，但当前控制台不会据此自动加载 `/themes/<id>/theme.css`。

若要定制当前控制台，请修改 `panel/ui/app/styles/`，在 `panel/ui/app/globals.css` 导入新增样式，然后在 `panel/ui` 执行 `npm run build:web` 并部署新的 `panel/web`。`panel/ui/public/themes/` 可保存静态主题资源，但不会自动启用。
## CSS 契约

主题应优先覆盖 CSS 自定义属性和少量组件规则，不应替换应用结构。选择器应限定在已有类名，例如 `.app-shell`、`.panel-card`、`.topbar`、`.sidebar-shell`、`.data-table` 和图表类名。主题不得隐藏安全关键字段，也不得注入外部脚本。

稳定主题契约版本为 `1`。建议优先覆盖 `--theme-*` 变量：

| 变量 | 用途 |
| --- | --- |
| `--theme-bg` | 应用画布背景。 |
| `--theme-bg-soft` | 次级画布和工作区背景。 |
| `--theme-surface` | 卡片、表格、控件表面。 |
| `--theme-surface-strong` | 强调或抬高表面。 |
| `--theme-text` | 主文本。 |
| `--theme-muted` | 次级文本。 |
| `--theme-border` | 标准边框。 |
| `--theme-border-soft` | 表格和卡片的弱分隔线。 |
| `--theme-accent` | 主操作和选中态颜色。 |
| `--theme-info` | 信息提示色。 |
| `--theme-success` | 健康/确认状态。 |
| `--theme-warning` | 警告/降级状态。 |
| `--theme-danger` | 严重/离线状态。 |
| `--theme-discovery` | 流量和发现类辅助视觉。 |
| `--theme-sidebar-bg` | 侧栏背景，可包含渐变。 |
| `--theme-sidebar-text` | 侧栏文本颜色。 |

示例：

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

组件级覆盖应保持小而可回退。主题可以调整密度和边框，但不应改变 DOM 假设、表格列可见性、认证 UI 或安全复核控件。
