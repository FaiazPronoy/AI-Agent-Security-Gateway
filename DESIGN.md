# Dhal console design

## Direction

An audit ledger, not a mission-control screen. The person using it is deciding whether money or data may move, so the page reads like a well-kept record: ruled lines, exact values, and color only where a decision is being stated.

Mode: Operate. Density is high, motion is minimal, and familiar table and form patterns are kept.

## Color

| Token | Light | Dark | Use |
|---|---|---|---|
| `--paper` | `#F6F3EC` | `#14130F` | Page |
| `--surface` | `#FFFDF8` | `#1E1C17` | Panels, inputs |
| `--raised` | `#EDE8DD` | `#2A2720` | Hover, selected |
| `--ink` | `#1C1B18` | `#F0ECE2` | Primary text |
| `--ink-2` | `#55514A` | `#B5AFA3` | Secondary text |
| `--rule` | `#DAD4C7` | `#39352C` | Lines |
| `--deny` | `#B3261E` | `#FF9C8F` | Blocked |
| `--deny-bg` | `#F9E4DF` | `#44201B` | Blocked background |
| `--ok` | `#1F6B45` | `#7FD6A6` | Allowed |
| `--ok-bg` | `#E0EFE5` | `#17382A` | Allowed background |
| `--wait` | `#7A4F00` | `#F2C468` | Needs a human |
| `--wait-bg` | `#F6E9C9` | `#3D2F12` | Needs-a-human background |
| `--focus` | `#1D4E89` | `#8FC1FF` | Focus ring, links |

Status is never shown by color alone. Each status has a word and an icon.

## Type

- UI: IBM Plex Sans, self-hosted. Sizes 12, 13, 14, 16, 20, 26 px.
- Data only (hashes, tool names, arguments, numbers): IBM Plex Mono.
- Numbers in tables are tabular.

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
