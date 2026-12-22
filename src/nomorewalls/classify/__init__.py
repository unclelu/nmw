"""Classification layer: region classifier engine + category grouping."""

from nomorewalls.classify.engine import (
    OVERALL_SENTINEL,
    CompiledCategories,
    build_region_report,
    classify,
    normalize,
    token_match,
)
from nomorewalls.classify.grouping import (
    AI_EXCLUDE_CTGS,
    DEFAULT_GROUP_URL,
    build_category_groups,
    fallback_group,
    url_test_group,
)
from nomorewalls.domain.constants import (
    ADBLOCK_GROUP_NAME,
    AI_GROUP_NAME,
    AI_STABLE_GROUP_NAME,
    REGION_GROUP_NAME,
)

__all__ = [
    "ADBLOCK_GROUP_NAME",
    "AI_EXCLUDE_CTGS",
    "AI_GROUP_NAME",
    "AI_STABLE_GROUP_NAME",
    "DEFAULT_GROUP_URL",
    "OVERALL_SENTINEL",
    "REGION_GROUP_NAME",
    "CompiledCategories",
    "build_category_groups",
    "build_region_report",
    "classify",
    "fallback_group",
    "normalize",
    "token_match",
    "url_test_group",
]
