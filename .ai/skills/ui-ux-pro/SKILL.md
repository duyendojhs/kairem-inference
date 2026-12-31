---
name: ui-ux-pro
description: "Production UI/UX and 60fps AI streaming standards for kairem.com and app.kairem.com with tokens, a11y, and Playwright/Lighthouse gates."
---

# Production UI/UX & AI Streaming Interface

Governs all frontend work on `kairem.com` (public/docs) and `app.kairem.com` (chat workspace, BYOK vault, routing & analytics dashboard).

## 1. Design Token System & Visual Hierarchy
1. Define all colors, typography scales, spacing, radii, shadows, and motion curves as semantic design tokens supporting light and dark themes—ban ad-hoc raw hex values.
2. Reserve high-contrast accent tokens exclusively for primary actions and active state indicators; maintain clear visual separation between navigation, workspace, and inspector panes.
3. Prevent layout thrashing: assign explicit intrinsic dimensions/skeletons to avatars, charts, badges, and code blocks (`CLS < 0.05`, `LCP < 1.5s`).

## 2. 60fps AI Streaming & Reasoning Ergonomics
1. **Virtualized 60fps Streaming:** Batch incoming SSE token deltas via `requestAnimationFrame` into virtualized message lists so long conversations never drop frames or jank scroll.
2. **Smart Auto-Scroll:** Pin viewport to bottom during generation, pause immediately on user upward scroll, and show a non-intrusive "Jump to latest" affordance.
3. **Reasoning & Controls:** Render `thinking`/`reasoning` blocks in collapsible disclosure panels (summary + elapsed time) without shifting surrounding text; expose an always-reachable Stop/Abort button wired to immediate stream cancellation (`I-08`).

## 3. Accessibility & Responsive Multi-Model UX
1. Enforce **WCAG 2.1 AA** contrast (`>= 4.5:1` body text, `>= 3:1` UI/icons), visible focus rings, keyboard-first flows (`Tab`, `Escape`, command palette), and polite ARIA live regions for stream status.
2. Design multi-model chat, BYOK key management (masked secrets, `I-02`), and routing policy tables to degrade cleanly across desktop, tablet, and mobile viewports with zero horizontal overflow.

## 4. Mandatory Frontend Verification Gate
- Run **Playwright E2E** offline tests covering token streaming, mid-stream abort, reasoning toggle, keyboard-only navigation, and light/dark themes.
- Run **Lighthouse CI** enforcing `Performance >= 90`, `Accessibility >= 95`, `CLS < 0.05`, and `LCP < 1.5s`.
