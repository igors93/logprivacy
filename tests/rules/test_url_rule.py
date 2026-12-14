from logprivacy.rules import UrlRule


def test_url_rule_finds_sensitive_parameter_value():
    text = "GET https://example.com/path?token=abc"
    findings = UrlRule().find(text)
    assert len(findings) == 1
    assert findings[0].category == "secret"
    assert text[findings[0].start : findings[0].end] == "abc"


def test_url_rule_full_mode_finds_whole_url():
    findings = UrlRule(redact_full=True).find("GET https://example.com/path?token=abc")
    assert len(findings) == 1
    assert findings[0].category == "url"
