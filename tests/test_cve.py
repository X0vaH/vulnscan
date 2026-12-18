import io
import json
import urllib.error
from pathlib import Path

from vulnscan.cve import NvdClient, enrich
from vulnscan.models import Host, Port, Service

SAMPLE = (Path(__file__).parent / "fixtures" / "nvd_sample.json").read_bytes()


class FakeOpener:
    def __init__(self, body: bytes = SAMPLE, error: int | None = None):
        self.body, self.error, self.calls = body, error, []

    def __call__(self, request, timeout=None):
        self.calls.append(request)
        if self.error:
            raise urllib.error.HTTPError(request.full_url, self.error, "err", {}, None)
        return io.BytesIO(self.body)


def _client(tmp_path, opener, key=None):
    return NvdClient(api_key=key, cache_dir=tmp_path, opener=opener, sleep=lambda s: None)


def test_lookup_keeps_matching_versions_sorted(tmp_path):
    opener = FakeOpener()
    cves = _client(tmp_path, opener).lookup(Service("ssh", "ExampleSSH", "7.4"))
    # 0003 est corrigée avant 7.0 ; 0004 n'a pas de configuration : on n'invente rien.
    assert [c.id for c in cves] == ["CVE-0000-0002", "CVE-0000-0001"]
    assert cves[0].score == 9.8
    assert cves[0].url == "https://nvd.nist.gov/vuln/detail/CVE-0000-0002"
    assert "keywordSearch=ExampleSSH+7.4" in opener.calls[0].full_url


def test_no_version_no_call(tmp_path):
    opener = FakeOpener()
    assert _client(tmp_path, opener).lookup(Service("ssh", "ExampleSSH", None)) == []
    assert opener.calls == []


def test_api_key_header(tmp_path):
    opener = FakeOpener()
    _client(tmp_path, opener, key="test-key").lookup(Service("ssh", "ExampleSSH", "7.4"))
    assert opener.calls[0].get_header("Apikey") == "test-key"


def test_cache(tmp_path):
    opener = FakeOpener()
    client = _client(tmp_path, opener)
    client.lookup(Service("ssh", "ExampleSSH", "7.4"))
    _client(tmp_path, opener).lookup(Service("ssh", "ExampleSSH", "7.4"))
    assert len(opener.calls) == 1


def test_enrich_survives_http_error(tmp_path):
    host = Host("192.0.2.1", [Port(22, Service("ssh", "ExampleSSH", "7.4"))])
    warnings = enrich([host], _client(tmp_path, FakeOpener(error=403)))
    assert host.cves == {}
    assert len(warnings) == 1 and "NVD" in warnings[0]


def test_enrich_fills_host(tmp_path):
    host = Host("192.0.2.1", [Port(22, Service("ssh", "ExampleSSH", "7.4"))])
    assert enrich([host], _client(tmp_path, FakeOpener())) == []
    assert [c.id for c in host.cves[22]] == ["CVE-0000-0002", "CVE-0000-0001"]


def test_bad_json(tmp_path):
    host = Host("192.0.2.1", [Port(22, Service("ssh", "ExampleSSH", "7.4"))])
    warnings = enrich([host], _client(tmp_path, FakeOpener(body=b"<html>")))
    assert warnings and host.cves == {}
    json.dumps(warnings)


def test_product_mapping_for_apache():
    from vulnscan.cve import _affects

    match = {
        "vulnerable": True,
        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        "versionStartIncluding": "2.4.0",
        "versionEndExcluding": "2.4.30",
    }
    assert _affects(match, "Apache httpd", "2.4.29")
    assert not _affects(match, "Apache httpd", "2.4.30")
    assert not _affects(match, "nginx", "2.4.29")
