# Brag Plan: Sentinel-PCC

## What is this app?
Sentinel-PCC is an out-of-band, zero-LLM Trusted Verification Kernel (TVK) and autonomous operations console that lets untrusted AI diagnose production outages while deterministic math, taint gates, and signed runbooks decide what touches the cluster.

## The angle
Walk viewers directly through an operational failure in the real Sentinel-PCC cockpit: `orders-service` hits a 91% heap leak cascading checkout latency to `295ms`, untrusted AI diagnoses the root cause, five zero-LLM safety gates verify capacity headroom (while blocking unsafe restarts and prompt injections at 0% ASR), `EOP-OOM-CLAMP` recovers the cluster in `< 1s`, and the `HMAC-SHA256` PoEM ledger proves every step cleanly.

## Hook (first 2-3 seconds)
Frame 0 opens directly inside the Sentinel-PCC Operations Console (`#0F1B2A`): clean green baseline across the 4-service topology (`api-gateway -> orders-service -> orders-db / session-cache`), then at `0.56s` `orders-service` flashes critical crimson (`MEM 91% · z=4.80`, `api-gateway p99 295ms`, `6 duplicates grouped`) as the hook lands: `"orders-service hits 91% RAM."` -> `"Checkout p99 spikes to 295ms."`

## Key moments (the middle)
- Live Dependency Graph isolating root cause `orders-service -> api-gateway` and grouping duplicate storm alerts (`6 duplicates grouped`, `z=4.80`).
- Zero-LLM Trusted Verification Kernel evaluating 3 explicit deterministic proofs on screen: Causal & Taint Clean (`[REDACTED_IP]`), Power-Grid N-1 Capacity (`+44.0% headroom <= 75% safe limit`), and contrasting Safety Blocks (`REJECTED_N1` cascade trap & `REJECTED_TAINT` prompt injection at `0.0% ASR`).
- Simulated operator cursor interacting with the real **3-Line Proof Card**, approving autonomous `EOP-OOM-CLAMP (restart_service)`, watching live telemetry recover (`MEM 91% -> 42%`, `p99 295ms -> 28ms`, `3/3 Hold Polls RECOVERED`), and locking a verified `PoEM HMAC-SHA256` + `EU DORA Art. 19` entry.

## Outro / punchline
Verified test & benchmark anchor (`python experiments/run_all.py && pytest -q -> [PASS] 0.0% ASR (0/35) · 100% N-1 Cascade Block · 202 passed`) beside the **Argus Panoptes** emblem: `"Zero-LLM Safety Airlock for Autonomous Operations"` (`202 Tests Passing · 4/4 Benchmarks PASS · MIT · SHA-Pinned CI`).

## User flow worth showing
**Entry -> Key Action -> Result:** Service topology detects live OOM fault (`mem_util 91%`, `z=4.80`) &rarr; Zero-LLM TVK runs 5 deterministic gates and populates the 3-Line Proof Card (`EOP-OOM-CLAMP`, N-1 headroom `+44.0%`) &rarr; Hold-Window Guard confirms recovery (`42% MEM`, `28ms p99`) and seals the immutable `PoEM HMAC-SHA256` chain.

## Tone
- **Preset:** `polished`
- **Creative direction:** Dark SOC control-room walkthrough: high-contrast precision telemetry under live failure, restrained motion, and cryptographic proof.
- **Interpretation:** Confident, deliberate pacing (`4` scenes across `21.0s`); titles slam cleanly and stay dead still with generous reading holds (`> 1.5s–3.4s`) while real cockpit panels drive the motion.

## Format: landscape — 1920x1080
## Duration: 21s

## Visual identity (from the project)
- **Background:** `#0F1B2A` (`dashboard/src/index.css`)
- **Surface / Panel:** `#161E2D` with `#2A3441` borders (`dashboard/src/index.css`)
- **Text:** `#F2F3F3` primary, `#94A3B8` secondary muted slate
- **Primary Brand Accent:** `#FF9900` (`dashboard/src/components/HeaderBar.tsx`)
- **Status Accents:** `#2ECC71` (Healthy/Recovered), `#D91515` (Critical/Blocked), `#539FE5` (Telemetry/Inspector Blue)
- **Display font:** `Inter` (700–900, crisp tracking)
- **Body / Telemetry font:** `JetBrains Mono` (500–700, `tabular-nums`)
- **Strongest visual element:** Sentinel-PCC `Service Health & Dependency Map` SVG + `3-Line Proof Card` + Recovery Hold Guard metrics

## Share copy (draft)
When `orders-service` hits 91% RAM and spikes checkout latency to 295ms, AI diagnoses the trace—then Sentinel-PCC runs 5 zero-LLM math and security gates to approve `EOP-OOM-CLAMP`, block cascade traps and prompt attacks, and prove recovery in an HMAC-SHA256 PoEM ledger.

## Audio direction
- **Role:** Sparse professional accents over a steady, clean instrumental bed.
- **Music:** `happy-beats-business-moves-vol-12-by-ende-dot-app.mp3` (bundled CC BY 4.0 track, `109.96 BPM`).
- **Music treatment:** Starts at `0s` with a `0.3s` soft fade-in at restrained `0.26` volume (`<= 0.30` for polished posture), holds steady underneath cockpit sequences, and smoothly fades out (`1.4s` fade) as the final brand lockup and bell resonance settle.
- **Music cue guidance:** Preset loaded from `C:\Users\sivak\.gemini\config\skills\brag\assets\music\cues\happy-beats-business-moves-vol-12-by-ende-dot-app.music-cues.md` (`109.96 BPM`). Key `strongCues` in `0–21s` window: **`4.39s`** (`0.84`), **`8.74s`** (`0.99`), **`13.11s`** (`0.98`), **`17.47s`** (`0.99`). Useful beat-grid points for sequential gate reveals: `5.34s`, `6.56s`, `7.64s`, `12.02s`, `15.29s`.
- **Audio-reactive treatment:** Subtle only; pre-extracted per-frame RMS / bass energy (`assets/music/audio-data.json` if extraction succeeds) gently modulates cockpit panel border aura / ambient radial glow (`opacity` / soft `box-shadow` spread). No waveform bars, no equalizer graphics, no text scaling.
- **SFX posture:** Restrained low/medium HF-risk picks (`sfx-analysis.md`), sparse (`5–6` crisp cues total), timed 1 frame after or directly on action/transition starts at `0.45–0.70` volume.
- **Audio-coupled moments:** Fault alert flash (`0.56s`), staggered 3-gate proof reveal (`5.34s / 6.56s / 7.64s`), cursor confirmation & hold recovery lock (`13.11s`), and final brand bell accent (`17.47s`).
- **Restraint rule:** Never trigger sharp high-frequency chimes on dense ticks; keep voiceover disabled (none requested); ensure zero token/secret strings ever appear on screen.

## Storyboard

### Scene 1 — Live Fault Detection (`failure-detected`) — 4.4s (`0.0s -> 4.4s`)
Shows the live Sentinel-PCC Operations Console at `t = 0.0` (baseline healthy 4-node DAG already rendered so frame 0 is sharp and full). At `0.56s`, fault injection strikes `orders-service`: card flips crimson (`#D91515`), `mem_util` jumps to `91%`, downstream `api-gateway` spikes to `295ms p99`, causal edge flashes `#FF9900`, and Anomaly Detector pops `PEAK z=4.80` + `6 duplicates grouped`. Concise two-line headline locks cleanly above (`orders-service hits 91% RAM.` -> `Checkout p99 spikes to 295ms.`) with `> 2.2s` settled read time.
- **Sequential/interaction:** Live topology fault cascade `orders-service -> api-gateway` + duplicate alert suppression badge.
- **Audio intent:** Crisp alert tension — subtle UI trigger click + restrained digital fault glitch at `0.56s`.
- **Audio-coupled idea:** Fault flash snapped within `±0.05s` of beat `0.56s`; scene exit wipe locks to strong cue **`4.39s`**.
- **Music:** `happy-beats-business-moves-vol-12-by-ende-dot-app.mp3` (`vol 0.26`, fade-in `0.3s`).
- **Transition mood:** Smooth high-contrast panel carry -> Scene 2 (`~4.4s`).

### Scene 2 — Zero-LLM Verification Kernel (`zero-llm-tvk`) — 6.4s (`4.4s -> 10.8s`)
Splits Layer 2 (Untrusted GenAI Hypothesis) from Layer 0 (Zero-LLM TVK). Top strip shows Scrubber proof (`[REDACTED_IP]`). Below, three large deterministic Gate Cards arrive sequentially (`4.85s`, `5.85s`, `6.85s` beat-grid aligned so every label >= 28px stays legible):
1. `Causal & Taint Gate: orders-service -> api-gateway · HMAC SHA Verified`
2. `Power-Grid N-1 Solver: +44.0% Headroom · DB Pool 39% (Safe <= 75%)`
3. `Cascade & Attack Guard: Blocks REJECTED_N1 Trap (1.34x) & Prompt Poison (0.0% ASR)`
At strong cue **`8.74s`**, the verdict stamp snaps cleanly to emerald: `APPROVED_AUTO · EOP-OOM-CLAMP · 0.32ms`, holding steady until `10.8s`.
- **Sequential/interaction:** 3 sequential Gate Cards + Verdict Seal stamp.
- **Audio intent:** Measured authority — quiet soft drop accents on gate arrivals, clean soft impact on `8.74s` approval seal.
- **Audio-coupled idea:** Gate cards aligned near beat grid (`4.85s`, `5.85s`, `6.85s`); verdict stamp beat-locked to **`8.74s`** strong cue.
- **Transition mood:** Clean hard-cut focus settle -> Scene 3 (`10.8s`).

### Scene 3 — Proof Card, Execution & Recovery (`verified-recovery`) — 6.4s (`10.8s -> 17.2s`)
Centered **3-Line Proof Card** (`Action: EOP-OOM-CLAMP (restart_service)`, `Span: orders-service -> api-gateway`, `Guard: Pre-signed rollback + Hold Guard`). An adapted `oversized-cursor` SVG selects and clicks the remediation button (`12.55s` beat, reversible opacity-swap label transition); at strong cue **`13.11s`**, metrics roll smoothly into **Verified Recovery**: `MEM 91% -> 42%`, `p99 295ms -> 28ms`, `3/3 POLLS · RECOVERED`. Bottom **PoEM Ledger Bar** stamps `PoEM HMAC-SHA256: Chain Verified · EU DORA Art. 19 Ready` cleanly until `17.2s`.
- **Sequential/interaction:** Simulated cursor click on 3-Line Proof Card (`12.55s`) + live metric transition + PoEM chain verification bar.
- **Audio intent:** Resolution and relief — UI cursor click followed by warm confirmation swell on `13.11s`.
- **Audio-coupled idea:** Simulated cursor click at `12.55s` beat + recovery green flip beat-locked to **`13.11s`** strong cue.
- **Transition mood:** Clean focus settle -> Scene 4 (`17.2s`, landing right onto **`17.47s`** strong beat).

### Scene 4 — Reproducible CLI & Brand Outro (`reproducible-outro`) — 3.8s (`17.2s -> 21.0s`)
Sentinel-PCC **Argus Panoptes** emblem, `"Sentinel-PCC"`, `"Zero-LLM Safety Airlock for Autonomous Operations"`, verification pills (`202 Tests Passing · 4/4 Benchmarks PASS · MIT · SHA-Pinned CI`), and terminal strip running `python experiments/run_all.py && pytest -q` (`[PASS] 0.0% ASR (0/35) · 100% N-1 Cascade Block · 202 passed`) lock in cleanly at **`17.47s`** strong beat and hold dead still for **`> 3.4s`** while music gently fades out.
- **Sequential/interaction:** Minimal terminal output reveal (`0.3s`), then crisp settled hold.
- **Audio intent:** Decisive sign-off — single resonant bell accent landing at `17.5s` while music bed fades smoothly to zero at `21.0s`.
- **Audio-coupled idea:** Brand lockup beat-locked to **`17.47s`** strong cue.
- **Transition mood:** Final settle and fade-out.

**Music mood for this video:** `polished` (clean, steady, restrained technical instrumentation)
**Audio summary:** A controlled `109.96 BPM` instrumental bed runs underneath crisp fault, verification, cursor, and recovery accents keyed directly to the track's `4.39s`, `8.74s`, `13.11s`, and `17.47s` strong beats before fading cleanly beneath the Sentinel-PCC bell ring.
