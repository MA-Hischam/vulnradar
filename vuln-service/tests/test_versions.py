from app.versions import compare, is_affected
from app.sources import parse_cpe, cpe_escape


def test_compare_numeric():
    assert compare("1.10", "1.9") == 1
    assert compare("120.0.6099.109", "120.0.6099.62") == 1
    assert compare("1.2.0", "1.2") == 0


def test_release_beats_prerelease():
    assert compare("1.0", "1.0beta") == 1
    assert compare("1.0rc1", "1.0rc2") == -1


def test_ranges():
    assert is_affected("23.00", end_excl="23.01")
    assert not is_affected("23.01", end_excl="23.01")
    assert is_affected("4.42", end_incl="4.42")
    assert is_affected("5.0", start_incl="5.0", end_excl="6.0")
    assert not is_affected("6.0", start_incl="5.0", end_excl="6.0")
    assert is_affected("9.9")  # no bounds: all versions
    assert is_affected("4.43", exact="4.43")
    assert not is_affected("", end_excl="2.0")


def test_cpe_parsing():
    p = parse_cpe(r"cpe:2.3:a:don_ho:notepad\+\+:8.5:*:*:*:*:*:*:*")
    assert p["vendor"] == "don_ho" and p["product"] == "notepad++" and p["version"] == "8.5"
    assert cpe_escape("notepad++") == r"notepad\+\+"


def test_platform_only_entries_are_skipped():
    from app.sources import parse_cve
    item = {"cve": {"id": "CVE-2016-0001", "descriptions": [{"lang": "en", "value": "x"}], "metrics": {},
        "configurations": [
            {"operator": "AND", "nodes": [
                {"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*"}]},
                {"cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:redhat:linux:7.0:*:*:*:*:*:*:*"}]}]},
            {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
                                      "versionEndExcluding": "9.0.1"}]}]}]}}
    products = parse_cve(item)["products"]
    assert len(products) == 1 and products[0]["end_excl"] == "9.0.1"
