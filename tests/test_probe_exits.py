def test_config_defaults_match_design():
    from probe_exits import CONFIG
    assert CONFIG["CONCURRENCY"] == 20
    assert CONFIG["TIMEOUT_SEC"] == 8
    assert CONFIG["PROBE_ATTEMPTS"] == 1
    assert CONFIG["BASE_PORT"] == 18000
    assert CONFIG["TRACE_URL"] == "https://www.cloudflare.com/cdn-cgi/trace"
    assert CONFIG["INPUT_META"] == "list.meta.yml"
    assert CONFIG["OUTPUT_META"] == "list.verified.meta.yml"
    assert CONFIG["MIHOMO_VERSION"]  # 非空锁定值，禁止 latest

def test_parse_args_limit_and_dry_run():
    from probe_exits import parse_args
    a = parse_args(["--limit", "20", "--dry-run"])
    assert a.limit == 20 and a.dry_run is True

import pytest
from probe_exits import AttributionResolver, ProbeResult, normalize_country

@pytest.mark.parametrize("probe,server,exp_code,exp_src", [
    (ProbeResult(True, "1.2.3.4", "DE", ""), "US", "DE", "exit"),     # 中转：出口优先于服务器
    (ProbeResult(True, "1.2.3.4", "DE", ""), None, "DE", "exit"),
    (ProbeResult(False, None, None, "timeout"), "US", "US", "server"),
    (ProbeResult(False, None, None, "connect"), None, None, "unknown"),
])
def test_decide_full_table(probe, server, exp_code, exp_src):
    a = AttributionResolver.decide(probe, server)
    assert (a.country_code, a.source) == (exp_code, exp_src)

@pytest.mark.parametrize("raw,exp", [("UK", "GB"), (" uk ", "GB"), ("de", "DE"),
                                      ("USA", None), ("", None), (None, None), ("D1", None)])
def test_normalize_country(raw, exp):
    assert normalize_country(raw) == exp
