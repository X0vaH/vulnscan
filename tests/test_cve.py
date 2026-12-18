from __future__ import annotations

import http.client
import io
import json
import os
import time
import urllib.error
import urllib.parse
from pathlib import Path

import pytest

from vulnscan.cve import NvdClient, _affects, enrich, normalize_version
from vulnscan.models import Host, Port, Service

SAMPLE = (Path(__file__).parent / "fixtures" / "nvd_sample.json").read_bytes()
PRODUCTS = {"examplessh": [("example", "examplessh")]}


class FakeOpener:
    def __init__(self, bodies=(SAMPLE,), error: Exception | None = None):
        self.bodies, self.error, self.calls = list(bodies), error, []

    def __call__(self, request, timeout=None):
        self.calls.append(request)
        if self.error:
            raise self.error
        body = self.bodies[min(len(self.calls), len(self.bodies)) - 1]
        return io.BytesIO(body)


def _client(tmp_path, opener, key=None):
    return NvdClient(
        api_key=key, cache_dir=tmp_path, opener=opener, sleep=lambda s: None, products=PRODUCTS
    )


def _ssh(version="7.4"):
    return Service("ssh", "ExampleSSH", version)


def _query(request) -> dict:
    return urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query)


def test_lookup_keeps_matching_versions_sorted(tmp_path):
    opener = FakeOpener()
    cves = _client(tmp_path, opener).lookup(_ssh())
    # 0003 est corrigée avant 7.0 ; 0004 n'a pas de configuration : on n'invente rien.
    assert [c.id for c in cves] == ["CVE-0000-0002", "CVE-0000-0001"]
    assert cves[0].score == 9.8
    assert cves[0].url == "https://nvd.nist.gov/vuln/detail/CVE-0000-0002"


def test_query_by_product_cpe_not_keyword(tmp_path):
    opener = FakeOpener()
    _client(tmp_path, opener).lookup(_ssh())
    q = _query(opener.calls[0])
    assert q["virtualMatchString"] == ["cpe:2.3:a:example:examplessh"]
    assert "keywordSearch" not in q


def test_pagination(tmp_path):
    page = json.loads(SAMPLE)
    first = dict(page, totalResults=5, resultsPerPage=4, startIndex=0)
    second = {
        "totalResults": 5,
        "resultsPerPage": 1,
        "startIndex": 4,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-0000-0005",
                    "descriptions": [],
                    "metrics": {},
                    "configurations": [
                        {"nodes": [{"cpeMatch": [{"vulnerable": True,
                            "criteria": "cpe:2.3:a:example:examplessh:7.4:*:*:*:*:*:*:*"}]}]}
                    ],
                }
            }
        ],
    }  # fmt: skip
    opener = FakeOpener([json.dumps(first).encode(), json.dumps(second).encode()])
    cves = _client(tmp_path, opener).lookup(_ssh())
    assert len(opener.calls) == 2
    assert _query(opener.calls[1])["startIndex"] == ["4"]
    assert "CVE-0000-0005" in [c.id for c in cves]


def test_unknown_product_no_call(tmp_path):
    opener = FakeOpener()
    assert _client(tmp_path, opener).lookup(Service("x", "Inconnu", "1.0")) == []
    assert opener.calls == []


def test_no_version_no_call(tmp_path):
    opener = FakeOpener()
    assert _client(tmp_path, opener).lookup(_ssh(None)) == []
    assert opener.calls == []


def test_api_key_header(tmp_path):
    opener = FakeOpener()
    _client(tmp_path, opener, key="test-key").lookup(_ssh())
    assert opener.calls[0].get_header("Apikey") == "test-key"
    assert "test-key" not in opener.calls[0].full_url


def test_cache_and_expiry(tmp_path):
    opener = FakeOpener()
    _client(tmp_path, opener).lookup(_ssh())
    _client(tmp_path, opener).lookup(_ssh("7.3"))
    assert len(opener.calls) == 1  # même produit : servi par le cache
    old = time.time() - 2 * 86400
    for f in tmp_path.glob("*.json"):
        os.utime(f, (old, old))
    _client(tmp_path, opener).lookup(_ssh())
    assert len(opener.calls) == 2  # cache expiré


def test_corrupt_cache_is_refetched(tmp_path):
    opener = FakeOpener()
    _client(tmp_path, opener).lookup(_ssh())
    for f in tmp_path.glob("*.json"):
        f.write_text("{tronqué", encoding="utf-8")
    assert _client(tmp_path, opener).lookup(_ssh())
    assert len(opener.calls) == 2


@pytest.mark.parametrize(
    "error",
    [
        urllib.error.HTTPError("u", 403, "err", {}, io.BytesIO()),
        urllib.error.URLError("timeout"),
        http.client.IncompleteRead(b""),
    ],
)
def test_enrich_survives_network_errors(tmp_path, error):
    host = Host("192.0.2.1", [Port(22, _ssh())])
    warnings = enrich([host], _client(tmp_path, FakeOpener(error=error)))
    assert host.cves == {}
    assert len(warnings) == 1 and "NVD" in warnings[0]


@pytest.mark.parametrize(
    "body",
    [
        b"<html>",
        b"[]",
        b'{"vulnerabilities": null}',
        b'{"vulnerabilities": [{"cve": null}, {"cve": {"descriptions": []}}, 5]}',
        b'{"vulnerabilities": [{"cve": {"id": "CVE-0000-0009", "configurations": [{"nodes": '
        b'[{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:example:examplessh:*:*:*:*:'
        b'*:*:*:*", "versionEndExcluding": 8}]}]}]}}]}',
    ],
)
def test_enrich_survives_unexpected_json(tmp_path, body):
    host = Host("192.0.2.1", [Port(22, _ssh())])
    warnings = enrich([host], _client(tmp_path, FakeOpener([body])))
    assert isinstance(warnings, list)
    json.dumps(warnings)


def test_enrich_fills_host(tmp_path):
    host = Host("192.0.2.1", [Port(22, _ssh())])
    assert enrich([host], _client(tmp_path, FakeOpener())) == []
    assert [c.id for c in host.cves[22]] == ["CVE-0000-0002", "CVE-0000-0001"]


def test_enrich_warns_on_unusable_version(tmp_path):
    host = Host("192.0.2.1", [Port(22, _ssh("2.0.8 or later"))])
    warnings = enrich([host], _client(tmp_path, FakeOpener()))
    assert host.cves == {}
    assert any("2.0.8 or later" in w for w in warnings)


@pytest.mark.parametrize(
    ("raw", "normalized"),
    [
        ("7.4", "7.4"),
        ("8.9p1", "8.9p1"),
        ("8.9p1 Ubuntu 3ubuntu0.10", "8.9p1"),
        ("8.0.32-0ubuntu0.22.04.2", "8.0.32"),
        ("2.4.29", "2.4.29"),
        ("1.1.1w", "1.1.1w"),
        ("5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1", "10.6.12"),
        ("2.4.41-rc1", None),
        ("3.0~beta2", None),
        ("1.3.6rc2", None),
        ("2.0.8 or later", None),
        ("for_Windows_8.1", None),
        ("", None),
    ],
)
def test_normalize_version(raw, normalized):
    assert normalize_version(raw) == normalized


def _range(**bounds):
    return {
        "vulnerable": True,
        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
        **bounds,
    }


def test_affects_ranges_and_vendor():
    pairs = [("apache", "http_server")]
    m = _range(versionStartIncluding="2.4.0", versionEndExcluding="2.4.30")
    assert _affects(m, pairs, "2.4.29")
    assert not _affects(m, pairs, "2.4.30")
    ibm = {"vulnerable": True, "criteria": "cpe:2.3:a:ibm:http_server:2.4.29:*:*:*:*:*:*:*"}
    assert not _affects(ibm, pairs, "2.4.29")


def test_affects_letters_padding_and_update():
    pairs = [("openssl", "openssl")]
    assert not _affects(
        {"vulnerable": True, "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
         "versionEndIncluding": "1.1.1t"}, pairs, "1.1.1w"
    )  # fmt: skip
    assert _affects(
        {"vulnerable": True, "criteria": "cpe:2.3:a:openssl:openssl:1.24.0:*:*:*:*:*:*:*"},
        pairs,
        "1.24",
    )
    ssh = [("openbsd", "openssh")]
    assert _affects(
        {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"},
        ssh,
        "8.9p1",
    )
    assert not _affects(
        {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"},
        ssh,
        "8.9p2",
    )


def test_cpe_update_dash_means_no_update():
    # Vu dans une vraie réponse NVD : « 9.9:- » = 9.9 sans p1/p2, pas « toutes les 9.9 ».
    ssh = [("openbsd", "openssh")]
    dash = {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:9.9:-:*:*:*:*:*:*"}
    assert _affects(dash, ssh, "9.9")
    assert not _affects(dash, ssh, "9.9p2")
    star = {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:9.9:*:*:*:*:*:*:*"}
    assert _affects(star, ssh, "9.9p2")


def test_exact_version_with_letter_is_strict():
    ftp = [("proftpd", "proftpd")]
    lettered = {"vulnerable": True, "criteria": "cpe:2.3:a:proftpd:proftpd:1.3.5e:*:*:*:*:*:*:*"}
    assert _affects(lettered, ftp, "1.3.5e")
    assert not _affects(lettered, ftp, "1.3.5a")
    assert not _affects(lettered, ftp, "1.3.5")
