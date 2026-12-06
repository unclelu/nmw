# Region Classifier Fix Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace naive substring region classification with a token-aware, scored matcher so `俄罗斯 | RUS #1` no longer lands in `美国` and no future two-letter collision can; harden `isfake` so poison nodes (`127.0.0.53:80-89`, all-8 UUID, `防范境外势力渗透`) never enter the pool again.

**Architecture:** Extract the `fetch.py:1379-1401` loop into a pure `classifier.py` module with normalized token matching and scored conflict resolution; migrate `fetch_config.yml` categories from flat key lists with `OVERALL` sentinel to explicit match tiers; unify the duplicated Clash/Meta group-building blocks to consume one classification result; harden `Node.isfake` with `ipaddress` loopback/private/reserved checks plus restored all-8-UUID rejection; add classification + fake-node reports so the next misclassification or poisoning is caught by CI, not by screenshot.

**Tech Stack:** Python 3.14, stdlib `re` + `unicodedata` + `ipaddress` + `csv`, PyYAML, pytest 9.2.0 (already installed)

**Spec:** Root-cause analysis in conversation m00001-m00057: `US in "RUS #1"` is `True` (fetch_config.yml:33), then `TW`'s `OVERALL` sentinel triggers `if ctgs and keys[-1]=='OVERALL': break` (fetch.py:1387) before `RU` is ever checked, yielding `['US']` len 1. Contrast case `RU_1|1.4MB/s` correctly yields `['RU']`. Proof artifact `snippets/nodes_US.meta.yml:124` contains `🇷🇺 俄罗斯 | RUS #1`. Poison analysis m00110-m00184: upstream `sources.list:107` (`*...peasoft/7907a8ee.../raw/` → single child `40b87245.../raw/`, 10 vmess `127.0.0.53:80-89` all-8 UUID named `防范境外势力渗透`) bypassed `fetch.py:622-641 isfake` because `FAKE_IPS:133` lacks `127.0.0.53` (only `127.0.0.1`), `port<20` misses 80-89, `isValidHost:90-102` ignores loopback, all-8-UUID check commented out (:633-634). Immediate removal done (source line commented, 10 nodes purged from `snippets/nodes*.yml`, `list*.yml`, `list_raw.txt`/`list.txt`); Task 6 makes the filter structural.

## Global Constraints

- No new third-party dependencies (stdlib `re`/`unicodedata` only; PyYAML/requests already in requirements.txt).
- Python 3.14 syntax allowed; must run on Windows pwsh (`PYTHONIOENCODING=utf-8` for flag emoji output).
- Matching stays case-sensitive for CJK but case-insensitive for Latin (normalized to upper once).
- Existing output paths unchanged: `snippets/nodes_<CTG>.yml`, `snippets/nodes_<CTG>.meta.yml`, `list.yml`, `list.meta.yml`.
- `fetch_config.yml` remains the single source of region definitions; no hardcoded country lists in `.py`.
- Typo fix `United Kindom` -> `United Kingdom` ships with config migration, not as a drive-by.

## Review Focus

- Node named `PERU VPN` must not match `RU` (ends-with-RU collision, same class as RUS/US).
- Node named `CHINA-telecom 01` must not match `CH` Switzerland (prefix collision).
- Node named `NETWORK-speednode_0027` must not match `TW` via `TW` in `NETWORK` nor `DE/SE/EE` via lowercase fragments.
- Node with only a flag and no text, e.g. `🇷🇺 #12`, must still classify as `RU` (flag-only path).
- Node with two strong signals, e.g. `🇺🇸 俄罗斯中转`, must surface as an explicit conflict in the report rather than silently picking one.
- Poison node `vmess 127.0.0.53:80 uuid 88888888-8888-8888-8888-888888888888` named `防范境外势力渗透` must be rejected by `isfake` even if its source returns (loopback + all-8 UUID double signal).
- Legitimate public node (e.g. `1.1.1.1:443`, valid domain) must never be flagged fake (no over-blocking of real servers).

---

### Task 1: Extract pure classifier with characterization tests

**Files:**
- Create: `classifier.py`
- Create: `tests/test_classifier.py`
- Modify: `fetch.py:1371-1401` (replace inline loop with import; no behavior change in this task)

**Interfaces:**
- Consumes: `FETCH_CONFIG['categories']` (`Dict[str, List[str]]`, insertion-ordered as in fetch_config.yml:30-46)
- Produces: `classify(name: str, categories: dict) -> list[str]` — returns matched category ids in scan order, byte-for-byte identical to current loop (including the `OVERALL` break bug). Later tasks change the body, not the signature (only `categories` value type widens).

- [ ] **Step 1: Write failing characterization tests**

```python
def test_rus_name_currently_matches_us_only():
    assert classify("🇷🇺 俄罗斯 | RUS #1", CATEGORIES) == ["US"]

def test_ru_underscore_name_matches_ru_only():
    assert classify("🇷🇺RU_1|1.4MB/s", CATEGORIES) == ["RU"]

def test_tw_overall_blocks_ru_after_us():
    assert classify("🇷🇺 俄罗斯 | RUS #1", CATEGORIES) == ["US"]  # documents premature break at TW
```

- [ ] **Step 2: Run tests to verify they fail (no module yet)**

Run: `$env:PYTHONIOENCODING="utf-8"; pytest tests/test_classifier.py -v`
Expected: FAIL with `ModuleNotFoundError: classifier` / `function not defined`

- [ ] **Step 3: Implement `classify(name, categories)` in `classifier.py` by moving the exact loop from `fetch.py:1382-1388` verbatim**

No normalization, no regex; copy `for ctg, keys ...: for key ...: if key in name` plus `if ctgs and keys[-1]=='OVERALL': break`.

- [ ] **Step 4: Run tests to verify they pass (bug reproduced as locked behavior)**

Run: `$env:PYTHONIOENCODING="utf-8"; pytest tests/test_classifier.py -v`
Expected: PASS (3/3 — proves extraction is faithful before the fix)

- [ ] **Step 5: Rewire `fetch.py` to call `classify()` with zero behavior delta**

Run: `$env:PYTHONIOENCODING="utf-8"; python -c "import fetch"` (import check) + `pytest tests/test_classifier.py -v`
Expected: PASS, no new output files touched

- [ ] **Step 6: Commit**

```bash
git add classifier.py tests/test_classifier.py fetch.py
git commit -m "refactor: extract region classify with characterization tests"
```

### Task 2: Token-aware scored matcher (the actual whack-a-mole killer)

**Files:**
- Modify: `classifier.py`
- Modify: `tests/test_classifier.py`

**Interfaces:**
- Consumes: `classify(name, categories)` signature unchanged; `categories` values may now be either legacy `List[str]` or new `Dict` tier form (Task 3 migrates config; matcher must accept both during transition).
- Produces: same signature; now returns `[]` (unclassified), `[X]` (clean single), or `[] + conflict record` for multi-match (caller in Task 4 treats multi as unclassified + logs). Scoring tiers: flag emoji exact `in` = strong (weight 10); CJK full name / English full name with word boundaries = 5; ISO code with boundaries = 3; single CJK char = 1, only counts if no strong signal fired.

- [ ] **Step 1: Write failing tests for the new semantics**

```python
def test_rus_does_not_match_us():
    assert classify("🇷🇺 俄罗斯 | RUS #1", CATEGORIES) == ["RU"]

def test_iso_code_needs_boundaries():
    assert "US" not in classify("🇷🇺 俄罗斯 | RUS #1", CATEGORIES)
    assert classify("🇺🇸 美国 | USA #1", CATEGORIES) == ["US"]
    assert classify("US_speednode_0027", CATEGORIES) == ["US"]

def test_peru_does_not_match_ru():
    assert classify("PERU 01", CATEGORIES) == []

def test_china_does_not_match_switzerland():
    assert classify("CHINA-telecom 01", CATEGORIES) == ["CN"]

def test_flag_only_classifies():
    assert classify("🇷🇺 #12", CATEGORIES) == ["RU"]

def test_dual_signal_is_conflict_not_silent_pick():
    assert classify("🇺🇸 俄罗斯中转", CATEGORIES) == []  # conflict -> unclassified, see Task 5 report
```

- [ ] **Step 2: Run to verify they fail on the Task-1 implementation**

Run: `$env:PYTHONIOENCODING="utf-8"; pytest tests/test_classifier.py -v`
Expected: FAIL on `test_rus_does_not_match_us` (`['US'] != ['RU']`) and boundary cases

- [ ] **Step 3: Implement in `classifier.py`: `normalize(name) -> str` (NFKC + Latin-upper fold for matching only, original kept for output) + `token_match(key, norm_name) -> bool`**

Approach: one helper, no new deps. Latin keys (`^[A-Z]{2,}$` and English words) match with regex `(?<![A-Z0-9])KEY(?![A-Z0-9])` on the upper-folded name; CJK/flag keys keep exact `in`. Remove the `OVERALL` break entirely in this function (control flow moves to config `priority` in Task 3; legacy list form with trailing `OVERALL` is ignored as a match key).

- [ ] **Step 4: Run tests to verify they pass**

Run: `$env:PYTHONIOENCODING="utf-8"; pytest tests/test_classifier.py -v`
Expected: PASS (all incl. Task-1 tests updated: `test_rus_name_currently_matches_us_only` now expects `["RU"]` — update that single assertion in the same step)

- [ ] **Step 5: Commit**

```bash
git add classifier.py tests/test_classifier.py
git commit -m "fix: token-aware region matching with boundaries"
```

### Task 3: Config schema migration (keys + OVERALL removal + typo)

**Files:**
- Modify: `fetch_config.yml:30-46`
- Modify: `classifier.py` (accept new tier form; keep legacy-list fallback for one release)
- Modify: `tests/test_classifier.py` (load real config file, not an inline copy)

**Interfaces:**
- Consumes: `classify()` from Task 2
- Produces: `fetch_config.yml` `categories` entries as explicit maps, e.g. `US: {flags: ["🇺🇸"], iso: ["US", "USA"], en: ["United States"], zh: ["美国"]}`; `priority` integer per category replaces `OVERALL` ordering hack (lower number wins ties; default 100). `TW.zh` keeps `["台湾"]`, drops bare `"台"` to a `fuzzy_zh: ["台"]` tier that never outranks a strong signal.

- [ ] **Step 1: Write failing config-shape test**

```python
def test_real_config_has_no_overall_sentinel():
    cfg = yaml.safe_load(open("fetch_config.yml", encoding="utf-8"))
    for ctg, spec in cfg["categories"].items():
        keys = spec if isinstance(spec, list) else spec.get("match", spec)
        assert "OVERALL" not in (keys if isinstance(keys, list) else str(keys))

def test_real_config_rus_classifies_ru():
    cfg = yaml.safe_load(open("fetch_config.yml", encoding="utf-8"))
    assert classify("🇷🇺 俄罗斯 | RUS #1", cfg["categories"]) == ["RU"]
```

- [ ] **Step 2: Run to verify it fails on current config**

Run: `$env:PYTHONIOENCODING="utf-8"; pytest tests/test_classifier.py::test_real_config_has_no_overall_sentinel -v`
Expected: FAIL (`OVERALL` in redir + TW)

- [ ] **Step 3: Migrate `fetch_config.yml`: expand every category to tier map, delete both `OVERALL` sentinels, fix `United Kindom` -> `United Kingdom`, move bare single-char `台`/`美`/`日` etc. into `fuzzy_zh` tier**

Keep `categories_disp` untouched. Keep insertion order identical so output file order is stable.

- [ ] **Step 4: Update `classifier.py` to read tier maps (strong tiers first, fuzzy last) with legacy-list fallback**

- [ ] **Step 5: Run full suite**

Run: `$env:PYTHONIOENCODING="utf-8"; pytest tests/ -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add fetch_config.yml classifier.py tests/test_classifier.py
git commit -m "fix: explicit region match tiers, drop OVERALL sentinel"
```

### Task 4: Unify Clash/Meta group construction (kill the duplication)

**Files:**
- Modify: `fetch.py:1371-1401` (classification call site), `fetch.py:1461-1511` (Clash groups + AI), `fetch.py:1512-1558` (Meta groups + AI)

**Interfaces:**
- Consumes: `classify()` + `FETCH_CONFIG['categories']` / `['categories_disp']`
- Produces: `build_region_groups(ctg_nodes: dict, names: list, disp: dict, exclude_ctgs: list) -> list[dict]` used by both Clash and Meta paths; `AI` group = `all_names - (CN | HK | RU)` computed once.

- [ ] **Step 1: Write failing test for the duplication contract**

```python
def test_clash_and_meta_use_same_group_builder():
    import inspect, fetch
    src = inspect.getsource(fetch.main)
    assert src.count("🤖 AI") == 1  # one builder, not two copy-pasted blocks
```

- [ ] **Step 2: Run to verify it fails**

Run: `$env:PYTHONIOENCODING="utf-8"; pytest tests/test_classifier.py -v`
Expected: FAIL (`2 != 1`)

- [ ] **Step 3: Implement `build_region_groups()` in `fetch.py` (or `classifier.py` if cleaner) and replace both copy-pasted blocks with two calls differing only in payload (`ctg_nodes` vs `ctg_nodes_meta`)**

No change to output schema, only dedup. `AI` exclude set `CN|HK|RU` becomes a named constant `AI_EXCLUDE_CTGS`.

- [ ] **Step 4: Verify byte-equivalence except the fixed RUS row**

Run: `$env:PYTHONIOENCODING="utf-8"; pytest tests/ -v`
Expected: PASS; manual `git diff --stat snippets/` shows only `nodes_US*.yml` losing the RUS row and `nodes_RU*.yml` gaining it

- [ ] **Step 5: Commit**

```bash
git add fetch.py tests/test_classifier.py
git commit -m "refactor: single region group builder for clash and meta"
```

### Task 5: Observability — classification report + CI gate

**Files:**
- Modify: `fetch.py:1592-1602` (stats block)
- Create: `tests/test_region_gate.py`

**Interfaces:**
- Consumes: per-node `(name, matched_list, chosen)` from the Task-2 matcher (add optional `explain=True` return without changing default call).
- Produces: `list_categories.csv` (`node,matched,chosen`) + stdout summary (`X clean, Y conflict, Z unclassified`) + non-zero exit in CI when a known-adversarial name regresses.

- [ ] **Step 1: Write failing gate test**

```python
def test_rus_never_in_us_snippet():
    txt = open("snippets/nodes_US.meta.yml", encoding="utf-8").read()
    assert "RUS #1" not in txt and "ru1.meowcat.me" not in txt
```

- [ ] **Step 2: Run to verify it fails on current generated snippets**

Run: `$env:PYTHONIOENCODING="utf-8"; pytest tests/test_region_gate.py -v`
Expected: FAIL (RUS row still in `snippets/nodes_US.meta.yml:124`)

- [ ] **Step 3: Implement report writing in `fetch.py` main (after `ctg_nodes` built): write `list_categories.csv`, print conflict/unclassified top-20 by count**

Keep it under 30 lines; reuse `csv` stdlib.

- [ ] **Step 4: Regenerate and verify**

Run: `$env:PYTHONIOENCODING="utf-8"; python fetch.py` then `$env:PYTHONIOENCODING="utf-8"; pytest tests/ -v`
Expected: PASS; `git diff snippets/nodes_US.meta.yml` shows the `🇷🇺 俄罗斯 | RUS #1` block removed

- [ ] **Step 5: Commit**

```bash
git add fetch.py tests/test_region_gate.py list_categories.csv
git commit -m "feat: region classification report and regression gate"
```

---

### Task 6: Poison-node filter hardening (`isfake` structural fix)

**Files:**
- Modify: `fetch.py:90-102` (`isValidHost` or new `is_fake_server`), `fetch.py:133-134` (`FAKE_IPS`), `fetch.py:622-641` (`isfake`)
- Create: `tests/test_poison_gate.py`

**Interfaces:**
- Consumes: `Node(data).isfake` (existing property, signature unchanged)
- Produces: `isfake == True` for any `server` that parses as `ipaddress` loopback/private/reserved/multicast/unspecified (covers `127.0.0.0/8` incl. `127.0.0.53`, `0.0.0.0`, `10/8`, `172.16/12`, `192.168/16`, `::1`) and for any `vmess/vless` with `uuid == DEFAULT_UUID` (`88888888-8888-8888-8888-888888888888`); domain servers keep current behavior (no new DNS lookups).

- [ ] **Step 1: Write failing poison tests**

```python
def test_loopback_53_is_fake():
    n = Node({"name": "x", "type": "vmess", "server": "127.0.0.53", "port": 80, "uuid": "88888888-8888-8888-8888-888888888888"})
    assert n.isfake is True

def test_all8_uuid_is_fake_even_on_public_port():
    n = Node({"name": "防范境外势力渗透", "type": "vmess", "server": "127.0.0.53", "port": 80, "uuid": "88888888-8888-8888-8888-888888888888"})
    assert n.isfake is True

def test_loopback_1_still_fake():
    n = Node({"name": "x", "type": "vmess", "server": "127.0.0.1", "port": 443, "uuid": "11111111-1111-4111-8111-111111111111"})
    assert n.isfake is True

def test_public_server_not_fake():
    n = Node({"name": "x", "type": "vmess", "server": "1.1.1.1", "port": 443, "uuid": "11111111-1111-4111-8111-111111111111"})
    assert n.isfake is False

def test_poison_sample_urls_are_fake():
    assert poison_url_rejected("vmess://eyJ2IjogIjIiLCJwcyI6ICJcdTk2MzJcdTgzMDNcdTU4ODNcdTU5MTZcdTUyQkZcdTUyOUJcdTZFMTdcdTkwMEYiLCJhZGQiOiAiMTI3LjAuMC41MyIsInBvcnQiOiAiODAiLCJpZCI6ICI4ODg4ODg4OC04ODg4LTg4ODgtODg4OC04ODg4ODg4ODg4ODgiLCJhaWQiOiAiMCIsInNjeSI6ICJhdXRvIiwibmV0IjogInRjcCIsInR5cGUiOiAibm9uZSIsImhvc3QiOiAiIiwicGF0aCI6ICIiLCJ0bHMiOiAiIiwicnAiOiAiY2hyb21lIn0=")
```

- [ ] **Step 2: Run to verify they fail on current `isfake`**

Run: `$env:PYTHONIOENCODING="utf-8"; pytest tests/test_poison_gate.py -v`
Expected: FAIL on `test_loopback_53_is_fake` (`isfake` is `False` — `127.0.0.53` not in `FAKE_IPS`, port 80 bypasses `<20`, UUID check commented out)

- [ ] **Step 3: Implement in `fetch.py`: extend `isfake` with `ipaddress.ip_address(server)` rejection of `is_loopback/is_private/is_reserved/is_multicast/is_unspecified` (guard with try/except for domain names) + restore all-8-UUID rejection for `vmess/vless`**

Keep `FAKE_IPS`/`port<20` as-is (defense in depth, not replaced). No DNS lookups.

- [ ] **Step 4: Run full suite**

Run: `$env:PYTHONIOENCODING="utf-8"; pytest tests/ -v`
Expected: PASS (classifier + region gate + poison gate all green)

- [ ] **Step 5: Commit**

```bash
git add fetch.py tests/test_poison_gate.py
git commit -m "fix: reject loopback/private servers and all-8 UUID poison nodes"
```
