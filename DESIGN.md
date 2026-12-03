# Windows System Doctor — Design System & Visual Audit

## 1. Visual Audit of Prior UI (Baseline Scorecard)

| Dimension | Prior Score | Concrete Evidence & Root Issue | Redesign Fix |
|---|---:|---|---|
| 1. Color consistency | 4/10 | Random hardcoded hexes outside `:root` (`src/renderer/styles.css:76` `#4785ff`/`#2451cf`, `L139-151` badge hexes, `L191-194` `#12213c`/`#0b1426`, `L219-223` severity track hexes, `L326` `#173a6c`/`#225cc2`). Permanently dark navy sidebar in light mode created a split theme. | Centralized all surfaces, borders, text, severity, and focus colors into semantic CSS custom properties (`src/renderer/tokens.css`) derived from `design-tokens.json` with true Light & Dark parity. |
| 2. Typography hierarchy | 5/10 | Sans-only stack (`src/renderer/styles.css:26`), no monospace font token for hex stop codes, event IDs, driver `.sys` paths, or service identifiers, and missing `tabular-nums` on dynamic metrics. | Added `--font-display`, `--font-sans`, and `--font-mono` (`Cascadia Mono` / `Consolas`) plus `font-variant-numeric: tabular-nums` on scores, pools, handles, durations, and timestamps. |
| 3. Spacing rhythm | 6/10 | Arbitrary mixed paddings/gaps (`13px`, `15px`, `19px`, `25px`, `26px`, `34px`, `48px` in `src/renderer/styles.css`) and 14 distinct border-radius values (`6px` through `20px`, `99px`, `999px`). | Normalized to a strict `4px` spacing scale (`4, 8, 12, 16, 20, 24, 32, 40px`) and 5 radius tokens (`6px, 8px, 12px, 16px, 9999px`). |
| 4. Component consistency | 5/10 | Navigation icons (`src/renderer/App.tsx:12-19, 107, 112`) used uneven Unicode symbols (`⌂`, `◌`, `◇`, `☑`, `↻`, `▤`, `✦`, `⚙`) that drift across DPI/font fallback. | Replaced all glyphs with a dedicated `1.5px`-stroke inline SVG vector icon library (`src/renderer/components/Icons.tsx`). |
| 5. Responsive behavior | 7/10 | Mobile `@media (max-width: 560px)` hid the Settings nav item via fragile positional selector `button:nth-of-type(n+6)` (`src/renderer/styles.css:425`). | Preserved all primary navigation targets cleanly at narrow widths and simplified responsive grid stacking without nth-child hiding. |
| 6. Dark / Light mode | 5/10 | Only followed `prefers-color-scheme` with no user-selectable theme toggle; light mode kept a dark `#101a2d` sidebar next to bright `#f3f6fb` cards. | Implemented explicit `dark` / `light` / `system` theme support (`data-theme` attribute) with cohesive neutral slate surfaces in both modes. |
| 7. Animation | 7/10 | Generally restrained, but `pulse-ring` hero and basic `.spinner` lacked clean state transitions. | Hardware-composited `transform`/`opacity` micro-transitions (`140ms–220ms cubic-bezier(0.16, 1, 0.3, 1)`), respecting `prefers-reduced-motion`. |
| 8. Accessibility | 6/10 | Approval dialog (`src/renderer/App.tsx:130-145`) did not handle `Escape` key closing, and some muted labels (`#788ca8` on `#0b1426` at `styles.css:199`) fell borderline on contrast. | Added `Escape` dismissal, higher-contrast text tokens (`>= 4.5:1`), explicit `aria-current="page"`, and preserved `:focus-visible` outlines. |
| 9. Information density | 5/10 | Pre-scan overview spent 400px of vertical height on a decorative `+` ring (`HealthOverview.tsx:46-58`), while deep kernel telemetry (drivers, pools, boot flags, bugcheck dumps) was hidden inside raw evidence items. | Replaced decorative orb with an asymmetric Kernel Readiness Console and added a dedicated **Kernel & Drivers** telemetry view (`KernelInspector.tsx`). |
| 10. Polish | 6/10 | Service status controls were missing despite IPC support; `selectedFindingId` selected unsorted index 0 (`store.ts:113`); history didn't auto-refresh after scans. | Fixed store bugs, surfaced live service status & theme switcher, and unified card borders, table density, and empty/error states. |

---

## 2. AI-Slop Patterns Eliminated

1. **Centered Glowing Orb Hero (`HealthOverview.tsx:48-50`, `styles.css:191-194`):** Removed the floating concentric `pulse-ring` `+` circle over a grid backdrop; replaced with an asymmetric split diagnostic console listing real kernel & OS subsystems ready for inspection.
2. **Gradient SaaS Banner (`RepairTimeline.tsx:81-84`, `styles.css:326`):** Replaced the `#173a6c -> #225cc2` gradient callout with a crisp bordered surface card matching the console hierarchy.
3. **Unicode Emoji/Symbol Icons (`App.tsx:12-19`, `Common.tsx:43`):** Replaced inconsistent text glyphs (`✦`, `⌂`, `◌`, `◇`, `☑`, `⚙`) with crisp geometric vector SVGs.
4. **Hardcoded Navy/Blue Palette:** Migrated from generic `#12213c` / `#2764e7` to neutral carbon obsidian (`#0b0e14` / `#12161f`) and clean engineering cobalt (`#2e90fa` dark / `#0f62fe` light) with zero purple tint.

---

## 3. System Rationale — *Obsidian Telemetry*

- **Surface Model:** Low-contrast neutral graphite layers (`#0b0e14` canvas -> `#12161f` panel -> `#171c28` inset) framed by crisp `1px` borders (`#222938` / `#313b4f`) instead of blurred glass blobs or heavy drop shadows.
- **Typography:** Windows native `Segoe UI Variable` for prose and headings paired with `Cascadia Mono` + `tabular-nums` for kernel addresses, BugCheck codes (`0x0000009F`), driver paths, pool sizes, and timestamps.
- **Single Primary Accent + Honest Severity Semantics:** Blue (`#2e90fa` / `#0f62fe`) is reserved strictly for primary actions, active navigation, and focus rings; emerald, amber, orange, and red appear exclusively on verified diagnostic severity and repair status indicators.
