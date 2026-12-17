# AgentGW console design

## Direction

An audit ledger, not a mission-control screen. The person using it is deciding whether money or data may move, so the page reads like a well-kept record: ruled lines, exact values, and color only where a decision is being stated.

Mode: Operate. Density is high, motion is minimal, and familiar table and form patterns are kept.

## Color

A cool grey page with white panels. Colour appears only where a decision is stated.

| Token | Light | Dark | Use |
|---|---|---|---|
| `--paper` | `#F3F5F7` | `#0F1216` | Page |
| `--surface` | `#FFFFFF` | `#171B21` | Panels, inputs |
| `--raised` | `#E8ECF0` | `#222831` | Hover, selected |
| `--ink` | `#14181D` | `#E8ECF1` | Primary text |
| `--ink-2` | `#4A5562` | `#A3AEBB` | Secondary text |
| `--rule` | `#D5DBE1` | `#2E3640` | Lines |
| `--deny` | `#B3261E` | `#FF9C8F` | Blocked |
| `--deny-bg` | `#FBE7E4` | `#3F1D1A` | Blocked background |
| `--ok` | `#1B6B47` | `#7FD6A6` | Allowed |
| `--ok-bg` | `#E1F1E8` | `#15342A` | Allowed background |
| `--wait` | `#7A4F00` | `#F2C468` | Needs a human |
| `--wait-bg` | `#F8EBCB` | `#3A2E13` | Needs-a-human background |
| `--focus` | `#1D4E89` | `#8FC1FF` | Focus ring, links |

Status is never shown by color alone. Each status has a word and an icon.

## Type

- UI: Atkinson Hyperlegible Next, self-hosted. Sizes 12, 13, 14, 16, 20 px.
- Data only (hashes, tool names, arguments, numbers): Atkinson Hyperlegible Mono.
- Both keep 0 and O, 1 and l apart, which matters when an operator compares account numbers for a lookalike.
- Tabular figures only in tables, sequence numbers and times. Prose uses the default figures.
## Space and shape

- Spacing: 4, 8, 12, 16, 24, 32 px.
- Radius: 4 px for controls, 6 px for panels.
- Depth comes from 1 px rules. There are no shadows.

## Interaction

- Hit targets: at least 32 px on desktop and 44 px on touch and phone widths.
- Every async action shows a spinner and disables itself while pending.
- Every data view has loading, empty and error states.
- Browser zoom is never disabled.
- Motion: 120 ms color transitions only, and none under `prefers-reduced-motion`.

## Never

Purple gradients, gradient text, emoji icons, glass effects, stat-card grids, eyebrow labels, colored side borders.
