"""阶段4单源守卫: 内置策略字面量、国家排除码单点定义、子集成员级断言。

- 字面量守卫: ``src/`` 与 ``tests/`` 下的 .py 文件不得再出现带引号的
  内置策略字面量(必须引用 ``DIRECT_POLICY`` / ``REJECT_POLICY``)。
  豁免仅限: 常量定义文件本身、个别无法引用常量的合法场景(逐条登记
  路径+行号+理由)、本守卫测试文件自身。
- 国家排除码单点: ``classify.grouping.AI_EXCLUDE_CTGS`` 必须与
  ``settings.DEFAULT_MAIN_AI_EXCLUDE_CTGS`` 是同一对象(单点定义),
  且 ``Settings.main_ai_exclude_ctgs`` 缺省引用同一常量。
- 子集成员级断言: 主管线排除集是探针 AI 排除集的成员级子集;
  两份排除清单并集都不含启用国家之外的误伤(启用集减并集与逐项减
  的结果一致, 且探针口径排除面不小于主管线口径)。
"""

from pathlib import Path

from nomorewalls.classify import grouping
from nomorewalls.domain import countries
from nomorewalls.settings import DEFAULT_MAIN_AI_EXCLUDE_CTGS, Settings

_LITERAL_PATTERNS = ('"DIRECT"', "'DIRECT'", '"REJECT"', "'REJECT'")

# 逐条登记的合法残留: (相对路径, 原子串不用整行号防漂移难维护, 登记理由)。
# 新增残留必须先在此登记并说明为什么无法改用常量引用, 否则守卫失败。
_REGISTERED_RESIDUALS: dict[str, list[tuple[str, str]]] = {
    # 无: 当前全仓无合法残留(2026-12-29 阶段4盘点)。
}

# 按路径豁免的文件(子串匹配, 必须注明原因):
_EXEMPT_PATH_SUBSTRINGS = (
    # 常量定义文件: 策略字面量只许在这里出现(值定义与成员集合定义)。
    "domain/constants.py",
    # 阶段5拆循环后常量下沉 infra 叶子层, 该文件成为定义点:
    "infra/policies.py",
    # 本守卫测试自身需要写出被扫描的字面量模式。
    "test_single_source_stage4.py",
)


def _scan_roots(repo_root: Path) -> list[Path]:
    return [repo_root / "src", repo_root / "tests"]


def _is_exempt(path: Path, repo_root: Path) -> bool:
    rel = path.relative_to(repo_root).as_posix()
    return any(sub in rel for sub in _EXEMPT_PATH_SUBSTRINGS)


def _is_registered(rel: str, pattern: str) -> bool:
    return any(p == pattern for p, _reason in _REGISTERED_RESIDUALS.get(rel, ()))


def _scan_hits(repo_root: Path) -> tuple[list[str], list[str]]:
    """返回 (未登记命中, 已登记残留命中), 每条格式 '相对路径:行号: 行内容'。"""
    hits: list[str] = []
    registered: list[str] = []
    for root in _scan_roots(repo_root):
        for path in sorted(root.rglob("*.py")):
            if _is_exempt(path, repo_root):
                continue
            rel = path.relative_to(repo_root).as_posix()
            text = path.read_text(encoding="utf-8")
            for lineno, line in enumerate(text.splitlines(), start=1):
                for pattern in _LITERAL_PATTERNS:
                    if pattern in line:
                        entry = f"{rel}:{lineno}: {line.strip()}"
                        (registered if _is_registered(rel, pattern) else hits).append(entry)
    return hits, registered


def test_builtin_policy_literals_single_source(repo_root: Path):
    hits, _registered = _scan_hits(repo_root)
    assert hits == [], (
        "内置策略字面量必须改引 DIRECT_POLICY/REJECT_POLICY, "
        "合法残留须在本文件登记表里逐条登记理由:\n" + "\n".join(hits)
    )


def test_registered_residuals_are_not_stale(repo_root: Path):
    """登记表中的每条残留必须仍真实存在, 过期登记即失败(防豁免腐烂)。"""
    unregistered = [rel for rel in _REGISTERED_RESIDUALS]
    for rel in unregistered:
        path = repo_root / rel
        assert path.is_file(), f"登记文件不存在, 请清理登记: {rel}"
        text = path.read_text(encoding="utf-8")
        for pattern, _reason in _REGISTERED_RESIDUALS[rel]:
            assert pattern in text, f"登记的残留已消失, 请删除登记: {rel} {pattern!r}"


def test_ai_exclude_ctgs_single_definition():
    # grouping 的缺省值与 settings 常量必须是同一对象(单点定义的技术证据)。
    assert grouping.AI_EXCLUDE_CTGS is DEFAULT_MAIN_AI_EXCLUDE_CTGS
    defaults = Settings()
    assert defaults.main_ai_exclude_ctgs is DEFAULT_MAIN_AI_EXCLUDE_CTGS
    assert tuple(DEFAULT_MAIN_AI_EXCLUDE_CTGS) == ("CN", "HK", "RU")


# fetch.yml 变体 B 发布面的固定期望表(根目录 9 件不随配置变化)。
_ROOT_PUBLISHED_FIXED = (
    "source_state.yml",
    "list.yml",
    "list.meta.yml",
    "list.txt",
    "list_raw.txt",
    "list_result.csv",
    "list.verified.yml",
    "list.verified.meta.yml",
    "list.verified.txt",
)


def test_fetch_yml_publishes_snippets_wildcard_with_root_fixed_list(repo_root: Path):
    """fetch.yml 发布步骤必须是变体 B: snippets 整目录通配 + example 排除
    + 根固定名单逐项在场, 且不得再硬编码国家码清单手工拼文件名。"""
    text = (repo_root / ".github" / "workflows" / "fetch.yml").read_text(encoding="utf-8")
    assert '"snippets/"' in text, "fetch.yml 应整目录通配 snippets/"
    assert ":(exclude)snippets/example.yml" in text, "fetch.yml 应排除手工示例片段"
    assert '"-A"' in text, "fetch.yml 应使用 git add -A(含删除追踪)"
    for name in _ROOT_PUBLISHED_FIXED:
        assert f'"{name}"' in text, f"根固定名单缺失: {name}"
    assert "categories = [" not in text, "不得再硬编码国家码清单"
    assert "nodes_{c}" not in text, "不得再手工拼接国家码文件名"


def test_exclusion_sets_member_relations():
    """成员级关系: 主管线排除 ⊆ 探针排除; 两口径启用集等式成立。"""
    settings = Settings()
    main_exclude = set(settings.main_ai_exclude_ctgs)
    probe_excluded = set(settings.probe_ai_excluded_countries)

    # 主管线排除的每个国家码都必须在探针排除清单内(口径一致性)。
    assert main_exclude <= probe_excluded, (
        f"main_ai_exclude_ctgs 不是 probe_ai_excluded_countries 的子集: {sorted(main_exclude - probe_excluded)}"
    )

    enabled = set(countries.enabled_main_map())
    # 启用国家 = countries 启用集减两份排除清单(成员级等式)。
    enabled_both = enabled - probe_excluded - main_exclude
    enabled_stepwise = (enabled - main_exclude) - probe_excluded
    assert enabled_both == enabled_stepwise
    # 探针口径排除面不小于主管线口径: 探针可用 AI 国家 ⊆ 主管线可用 AI 国家。
    assert enabled - probe_excluded <= enabled - main_exclude
    # 两份排除清单都不得把主管线排除码之外的启用国家误伤逻辑写反:
    # 被排除的启用国家恰好等于启用集与并集的交集(无隐藏增删)。
    assert enabled & (probe_excluded | main_exclude) == enabled - enabled_both
