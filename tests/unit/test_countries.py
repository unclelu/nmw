from nomorewalls.domain import countries


def test_country_count_and_priority():
    assert len(countries.countries()) == 250
    assert countries.verified_priority() == (
        "JP",
        "US",
        "HK",
        "TW",
        "SG",
        "CA",
        "FR",
        "GB",
        "KR",
        "DE",
        "CN",
        "RU",
    )


def test_tw_and_cn_display():
    assert countries.group_name("TW") == "🇨🇳 台湾"
    assert countries.countries()["TW"]["flag"] == "🇹🇼"
    assert countries.countries()["TW"]["name_zh"] == "台湾"
    assert countries.group_name("CN") == "🇨🇳 中国"


def test_enabled_main_map_has_12():
    enabled = countries.enabled_main_map()
    assert set(enabled) == {
        "JP",
        "US",
        "HK",
        "TW",
        "SG",
        "CA",
        "FR",
        "GB",
        "KR",
        "DE",
        "CN",
        "RU",
    }


def test_reverse_code_map_251_with_legacy_tw():
    mapping = countries.reverse_code_map()
    assert len(mapping) == 251
    assert mapping["🇹🇼 台湾"] == "TW"
    assert mapping["🇨🇳 台湾"] == "TW"
    assert mapping["🇨🇳 中国"] == "CN"


def test_unlisted_and_none_codes():
    assert countries.group_name("XX") == "🇽🇽 XX"
    assert countries.flag_for(None) == "🌐"
    assert countries.display_name(None) == "未知"
    assert countries.node_label("TW") == "🇹🇼 台湾"


def test_flag_for_length_guard():
    assert countries.flag_for("USA") == "🌐"
    assert countries.flag_for("U") == "🌐"
    assert countries.flag_for("US") == "🇺🇸"
    assert countries.flag_for("XX") == "🇽🇽"
