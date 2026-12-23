# Hyperframes Composition Brief: Sentinel-PCC

## Objective
Create a `21.0s` polished Reproducible Demonstration video showcasing **Sentinel-PCC** detecting an operational production failure, verifying recovery safely inside a Zero-LLM Trusted Verification Kernel (TVK), blocking unsafe cascades and attacks, executing bounded recovery, and sealing cryptographic proof.

## Output
- **Composition directory:** `e:\Project Sentinel\brag-output\composition/`
- **Rendered video:** `e:\Project Sentinel\brag-output\brag.mp4`
- **Poster frame (baked at frame 0):** `e:\Project Sentinel\brag-output\brag.jpg`
- **Format:** `landscape` — `1920x1080` at `30 fps`
- **Duration:** `21s` (`21.0s`)

## Source Material
- **Project root:** `e:\Project Sentinel`
- **Primary files read:**
  - `README.md`
  - `dashboard/index.html`
  - `dashboard/src/index.css`
  - `dashboard/src/components/HeaderBar.tsx`
  - `dashboard/src/components/DemoControlBar.tsx`
  - `dashboard/src/components/TopologyHealthPanel.tsx`
  - `dashboard/src/components/HitlProofCardPanel.tsx`
  - `dashboard/src/components/IncidentCausalPanel.tsx`
  - `dashboard/src/components/PoemLedgerPanel.tsx`
  - `dashboard/src/mockData.ts`
  - `docs/DEMO_WALKTHROUGH.md`
  - `scripts/run_demo.ps1`
- **Product name:** `Sentinel-PCC`
- **Tagline / strongest claim:** `AI proposes. Zero-LLM math verifies.` / `Zero-LLM Safety Airlock for Autonomous Operations`
- **Key UI or visual moment to recreate:**
  - 4-service live Dependency Topology (`api-gateway -> orders-service -> orders-db / session-cache`) failing with `orders-service mem_util 91% (z=4.80)`
  - Zero-LLM 5-Gate TVK + N-1 Capacity check (`+44.0% headroom <= 75% safe limit`) + contrasting `REJECTED_N1` / `REJECTED_TAINT` (`0.0% ASR`) block proof
  - Interactive 3-Line Proof Card (`EOP-OOM-CLAMP`) + verified hold-window recovery (`MEM 91% -> 42%`, `p99 295ms -> 28ms`) + `PoEM HMAC-SHA256` & `EU DORA Art. 19` ledger stamp
- **Copy that must appear verbatim:**
  - `Sentinel-PCC`
  - `orders-service` -> `api-gateway`
  - `EOP-OOM-CLAMP`
  - `APPROVED_AUTO`
  - `Safe Limit <= 75% Pool`
  - `Chain Verified`
  - `Zero-LLM Safety Airlock for Autonomous Operations`
  - `python experiments/run_all.py && pytest -q`

## Creative Direction
- **Tone preset:** `polished`
- **Creative direction:** Dark SOC control-room walkthrough showing real fault detection, zero-LLM safety gating, and cryptographic self-healing.
- **LOOK line:** `LOOK: dark graphite console canvas #0F1B2A, raised panel cards #161E2D, crisp 2px steel borders #2A3441, high-contrast ink #F2F3F3, AWS-ops orange accent #FF9900, emerald recovery #2ECC71, crimson fault #D91515, telemetry blue #539FE5, Inter (700/900) display headings, JetBrains Mono (500/700) metrics >= 28px.`
- **Angle:** Show the exact failure-to-recovery loop of Sentinel-PCC cleanly in 4 focused scenes (`21.0s`), starting immediately with live UI on Frame 0 so every frame communicates working software instead of marketing abstractions.
- **Hook:** Baseline green topology turns critical crimson at `0.56s` as `orders-service` hits `91%` memory and `api-gateway` p99 spikes to `295ms`.
- **Outro / punchline:** Verified benchmark & test anchor (`python experiments/run_all.py && pytest -q -> [PASS] 0.0% ASR (0/35) · 100% N-1 Cascade Block · 202 passed`) beside the **Argus Panoptes** emblem, `"Zero-LLM Safety Airlock for Autonomous Operations"`, and verification pills (`202 Tests Passing · 4/4 Benchmarks PASS · MIT · SHA-Pinned CI`).
- **Avoid:**
  - Generic SaaS copy
  - Abstract filler waveforms or decorative particles
  - Any secrets, real control-plane tokens (`dev-control-plane-token`), private IPs, or personal data (`[REDACTED_IP]`, `[REDACTED_API_KEY]` only as scrubber demonstration strings)
  - Small DOM text `< 28px` held `>= 0.5s` (`text_below_floor` craft compliance)

## Visual Identity
- **Background:** `#0F1B2A` (solid with subtle local radial vignette glow — avoid banding linear full-screen gradients)
- **Panel Surface:** `#161E2D` (`border: 2px solid #2A3441`)
- **Text:** `#F2F3F3` primary, `#CBD5E1` secondary (`WCAG AA >= 4.5:1` verified)
- **Accent:** `#FF9900` primary brand accent, `#2ECC71` safe/healthy, `#D91515` fault/block, `#539FE5` inspector/telemetry
- **Display font:** `Inter` (bundled in Hyperframes)
- **Body / Code font:** `JetBrains Mono` (bundled in Hyperframes)

## Storyboard Summary (`21.0s` total)
1. **Scene 1 (`scene-1-detect`) — `0.0s -> 4.4s` (`duration 4.4s`):** Live 4-service topology starts visible at Frame 0; fault strikes `orders-service` at `0.56s` (`MEM 91%`, `p99 295ms`, `z=4.80`, `6 duplicates grouped`); hook copy locks above and holds cleanly until beat `4.39s`.
2. **Scene 2 (`scene-2-verify`) — `4.4s -> 10.8s` (`duration 6.4s`):** Untrusted Diagnosis vs Zero-LLM TVK airlock: scrubber redaction chip + 3 sequential Gate Cards (Causal/Taint Clean, N-1 `+44.0% headroom`, Blocks `REJECTED_N1` & `0.0% ASR` injection) culminating in emerald `APPROVED_AUTO · 0.32ms` verdict stamp at strong cue `8.74s`.
3. **Scene 3 (`scene-3-recover`) — `10.8s -> 17.2s` (`duration 6.4s`):** Interactive **3-Line Proof Card** (`EOP-OOM-CLAMP`) + cursor click action -> beat-locked **`13.11s`** metric transition (`91% -> 42% MEM`, `295ms -> 28ms p99`, `3/3 POLLS · RECOVERED`) + `PoEM HMAC-SHA256: Chain Verified · EU DORA Art. 19 Ready`.
4. **Scene 4 (`scene-4-outro`) — `17.2s -> 21.0s` (`duration 3.8s`):** Sentinel-PCC **Argus Panoptes** mark, `"Zero-LLM Safety Airlock for Autonomous Operations"`, verification pills (`202 Tests Passing · 4/4 Benchmarks PASS · MIT · SHA-Pinned CI`), and verified CLI output (`python experiments/run_all.py && pytest -q` -> `[PASS] 0.0% ASR (0/35) · 100% N-1 Cascade Block · 202 passed`) locked on **`17.47s`** strong beat and held settled for `> 3.4s`.

## Audio
- **Audio role:** Steady, restrained instrumental bed with clean motion-matched UI/impact cues.
- **Music:** `assets/music/happy-beats-business-moves-vol-12-by-ende-dot-app.mp3` (`data-volume="0.26"`, `data-fade-in="0.3"`, `data-fade-out="1.4"`, `data-track-index="10"`).
- **Music cue guidance:** Bundled preset `assets/music/cues/happy-beats-business-moves-vol-12-by-ende-dot-app.music-cues.json` (`109.96 BPM`, `strongCues`: `4.39s`, `8.74s`, `13.11s`, `17.47s`; `beats` grid: `0.56s`, `5.34s`, `6.56s`, `7.64s`, `12.02s`, `15.29s`).
- **Audio-reactive treatment:** Subtle only; modulate outer glow/ambient depth on main cockpit container using pre-extracted `assets/music/audio-data.json` (or fallback music cue energy if `numpy` unavailable).
- **Audio-coupled moments:**
  - `0.56s` Fault trigger (`ui/click2.ogg` + subtle `interface/glitch_002.ogg`)
  - `5.34s / 6.56s / 7.64s` Gate cards (`interface/drop_001.ogg`, `interface/drop_002.ogg`, `casino/card-slide-1.ogg`)
  - `8.74s` TVK approval verdict (`impact/impactSoft_medium_001.ogg`)
  - `12.55s` Cursor click (`ui/click2.ogg`) & `13.11s` Verified recovery (`impact/impactSoft_medium_001.ogg`)
  - `17.47s` Final brand shield payoff (`impact/impactBell_heavy_000.ogg`)

## Hyperframes Requirements Checklist
- Use `<template>` and `#root` inside `compositions/*.html` sub-compositions; match `data-composition-id`, host id, and `window.__timelines[id]`.
- Animate child elements with `gsap.fromTo(...)`; never tween `.clip` visibility/display/autoAlpha or clash CSS `transform` with GSAP.
- Keep all readable DOM copy `>= 28px` at `1920x1080` and hold every line above its reading-time floor; ensure Frame 0 is non-empty.
- Pass `npx hyperframes check --json --snapshots` cleanly before `npx hyperframes render --quality delivery`.
