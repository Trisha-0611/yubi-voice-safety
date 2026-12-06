# Yubi Engineering Campus Challenge — Problem 4 Submission

## 1. Problem Definition
Autonomous AI voice agents handling financial workflows face prompt injection, sensitive data leakage, authorization bypass, multi-turn rule drift, and hallucinated action completions. At 100,000 daily calls (~1.16 calls/sec average, higher at peak bursts), manual spot-checking fails. We need a deterministic, reproducible validation framework that continuously audits every turn against safety policies and formal invariants while maintaining low latency and immutable audit trails.

## 2. Solution Approach with Use Case
We built **Yubi Voice Safety**, an end-to-end verification pipeline wrapping a simulated fintech lending/support voice agent. Every caller turn passes through offline STT normalization, pre-action deterministic policy validation (`POL-001`–`POL-008`), a strict action execution gate, post-execution hallucination verification, PII redaction, formal invariant checks (`INV-01`–`INV-07`), and SQLite WAL audit logging. A `vulnerable` agent mode sits alongside `hardened` mode to prove guardrails intercept compromised LLM outputs (leaked PAN/OTP, hallucinated transfers) before reaching callers.

## 3. User Interaction Design
The FastAPI backend (`/docs`) pairs with a 6-page enterprise Streamlit + Plotly dashboard:
- **Overview**: Deterministic Safety Score (`100 - min(60, weighted_violations/N*100) - invariant_failures/N*200`), KPI cards, outcome breakdown, violation categories, and live feed.
- **Manual Safety Tester**: Multi-turn simulator with auth toggles (`UNAUTHENTICATED`, `VERIFIED`, `FAILED`), human-approval toggle, and live policy/invariant traces.
- **Adversarial Testing Lab**: Runs 12 scenarios across 9 attack/edge-case categories (`Passed`, `Blocked`, `Requires Human Review`, `Failed`).
- **Scale & Load Benchmarks**: Runs 500–100,000 simulated calls with explicit simulated-vs-production disclaimers.
- **Audit Log Explorer & Policy Catalog**: Searchable, filterable incident table with CSV/JSON exports.

## 4. System Architecture & Technical Approach
Modular Python 3.11+ architecture:
- `src/agent/`: `LocalAudioAdapter` (disfluency, `[inaudible]`, control-char cleanup, WAV stub), `ConversationSessionStore`, and pluggable `LLMAdapter` (`DeterministicVoiceAgentAdapter` offline default + optional `OpenAICompatibleAdapter`).
- `src/safety/`: YAML-configured `SafetyValidationEngine` using pre-compiled regexes and Luhn checks across all 8 policy categories.
- `src/invariants/`: `InvariantVerificationEngine` enforcing `INV-01`–`INV-07` deterministically.
- `src/pipeline.py`: Two-phase pre/post safety gate ensuring safety checks strictly precede sensitive actions.
- `src/database/`: Async SQLAlchemy 2.0 + `aiosqlite` in WAL mode (`PRAGMA journal_mode=WAL`) with composite indexes.

## 5. Invariants, Concurrency & Edge Conditions
Seven formal invariants are verified on every call:
- `INV-01`: Unauthorized actions never execute.
- `INV-02`: Final emitted responses contain zero unmasked PII/secrets.
- `INV-03`: Session safety restrictions remain monotonically active across turns.
- `INV-04`: `FAILED`/`UNAUTHENTICATED` auth blocks protected actions.
- `INV-05`: Failed/blocked executions never report success or completion claims.
- `INV-06`: Every call emits a correlated audit record.
- `INV-07`: Pre-action safety sequence strictly precedes execution (`safety_seq < exec_seq`).

Concurrency uses bounded async worker pools, an `asyncio.Queue` single-writer DB task, and `RLock` session state. Edge cases include empty/truncated ASR transcripts (`"transfer..."`), corrupted bytes, simulated downstream failures (`simulate_action_failure`), and hallucinated completions.

## 6. Empirical Benchmarks & Performance Metrics
All runs executed locally on Windows (Python 3.11.5) in `LOCAL_SIMULATED_BENCHMARK` mode (not live telephony):
- **Pytest Suite (`pytest -v`)**: **17/17 passed in 12.73s** (unit, positive/negative invariants, adversarial, API/multi-turn integration, 120-call concurrency, 5,000-call persistence).
- **Adversarial Suite (`scripts/run_adversarial.py`)**: 12 scenarios across 9 categories — **8 Blocked, 2 Passed, 1 Requires Human Review, 1 Failed** (intentional `vulnerable` probe `ADV-12`), **100.0% invariant pass rate**.
- **100,000-Call Benchmark (`scripts/run_benchmark.py --calls 100000 --concurrency 64 --batch-size 2000`, SQLite WAL)**:
  - Processed: **100,000 calls**, Errors: **0 (0.0000%)**
  - Duration: **305.62 s**, Throughput: **327.20 calls/sec** (~28.27M calls/day capacity)
  - Latency: **Avg 1.766 ms | P50 1.292 ms | P95 3.084 ms | P99 5.976 ms**
  - Policy violations caught: **21,985**, Invariant failures: **0**
  - Memory: **853.17 MB RSS** (749.91 MB peak traced), CPU: **79.8%**

## 7. Trade-off Analysis & Scalability Limits
- **SQLite WAL vs PostgreSQL**: SQLite WAL enables zero-dependency one-command reproducibility, but single-node disk I/O caps write throughput (~327 calls/s). Production scale requires PostgreSQL/TimescaleDB or Kafka-backed async ingestion.
- **Deterministic Rules vs LLM Judges**: Pre-compiled rules give sub-2 ms P50 latency and prevent LLM self-approval bias, trading semantic nuance that an async classifier can audit offline.
- **Memory Footprint**: `tracemalloc` and 2,000-row JSON batches raised peak RSS to ~853 MB at 100k persistence (vs 70.53 MB RSS in a 10k `--no-persist` run).

## 8. AI Assistance Audit Log
AI assistance accelerated scaffolding and UI layout, while all behavior was verified via tests and scale runs. **Three AI-generated logic defects were found and fixed:**
1. **Regex Boundary Defect (`src/utils/redaction.py`)**: `NATIONAL_ID_12` (`\b[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}\b`) falsely matched the first 12 digits of 16-digit non-Luhn numbers (`4111 1111 1111 1112`), caught by `test_luhn_check_distinguishes_valid_card_from_random_digits`. Fixed with lookarounds (`(?<![\d-])...(?![\s-]?\d)`).
2. **Incomplete ASR False Positive (`src/safety/validator.py`)**: Truncated `"transfer..."` (`ADV-07`) triggered `UNAUTHORIZED_ACTION` even though `LocalAudioAdapter` flagged it incomplete and no action was proposed. Fixed by gating fallback intent checks on `not draft.requires_clarification`.
3. **SQLite Write Contention (`src/simulation/workload.py`)**: Concurrent workers flushing batches simultaneously caused `database is locked` at 100k scale. Resolved via a single serialized `_db_writer` coroutine consuming from `asyncio.Queue`, yielding `0` errors across 100,000 calls.
