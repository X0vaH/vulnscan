import asyncio
import json
import threading

import pytest

from vulnscan import cli
from vulnscan.engines import nmap


@pytest.fixture
def ssh_server():
    """Serveur factice sur 127.0.0.1 dans son propre fil, pour un main() synchrone."""
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    state = {}

    async def handle(reader, writer):
        writer.write(b"SSH-2.0-OpenSSH_8.9\r\n")
        await writer.drain()
        writer.close()

    async def run():
        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        state["port"] = srv.sockets[0].getsockname()[1]
        state["srv"] = srv
        ready.set()

    thread = threading.Thread(target=lambda: (loop.run_until_complete(run()), loop.run_forever()))
    thread.start()
    ready.wait(5)
    yield state["port"]

    async def shutdown():
        state["srv"].close()
        await state["srv"].wait_closed()

    asyncio.run_coroutine_threadsafe(shutdown(), loop).result(5)
    loop.call_soon_threadsafe(loop.stop)
    thread.join(5)
    loop.close()


def test_public_target_refused(capsys):
    assert cli.main(["8.8.8.8"]) == 2
    assert "--autorise" in capsys.readouterr().err


def test_bad_ports(capsys):
    assert cli.main(["127.0.0.1", "-p", "70000"]) == 2
    assert "Ports" in capsys.readouterr().err


def test_nmap_missing(monkeypatch, capsys):
    monkeypatch.setattr(nmap, "nmap_available", lambda: False)
    assert cli.main(["127.0.0.1", "--moteur", "nmap", "-p", "22"]) == 2
    assert "Nmap" in capsys.readouterr().err


def test_full_scan_writes_reports(ssh_server, tmp_path, monkeypatch):
    def no_nvd(*args, **kwargs):
        raise AssertionError("NVD ne doit pas être appelé sans --cve")

    monkeypatch.setattr(cli, "NvdClient", no_nvd)
    base = tmp_path / "r"
    code = cli.main(["127.0.0.1", "-p", str(ssh_server), "-o", str(base), "--delai", "1"])
    assert code == 0
    assert (tmp_path / "r.html").exists()
    data = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert data["hosts"][0]["ports"][0]["service"]["version"] == "8.9"


def test_cve_flag_uses_client(ssh_server, tmp_path, monkeypatch):
    calls = []

    class FakeClient:
        def __init__(self, api_key, cache_dir):
            calls.append(api_key)

        def pairs_for(self, product):
            return [("openbsd", "openssh")]

        def lookup(self, service):
            return []

    monkeypatch.setattr(cli, "NvdClient", FakeClient)
    monkeypatch.setenv("NVD_API_KEY", "test-key")
    code = cli.main(["127.0.0.1", "-p", str(ssh_server), "-o", str(tmp_path / "r"), "--cve"])
    assert code == 0 and calls == ["test-key"]


@pytest.mark.parametrize("value", ["nan", "inf", "0", "-1", "1000"])
def test_bad_delay(value, capsys):
    assert cli.main(["127.0.0.1", "-p", "22", "--delai", value]) == 2
    assert "--delai" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv",
    [[], ["127.0.0.1", "--moteur", "x"], ["127.0.0.1", "--delai", "abc"], ["127.0.0.1", "--zzz"]],
)
def test_argparse_errors_in_french(argv, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    assert exc.value.code == 2
    err = capsys.readouterr().err
    for english in ("required", "invalid choice", "invalid float", "unrecognized", "usage:"):
        assert english not in err


def test_version_help_in_french(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--aide"])
    out = capsys.readouterr().out
    assert "show program" not in out and "positional" not in out


def test_unwritable_report(ssh_server, tmp_path, capsys):
    (tmp_path / "d.html").mkdir()
    code = cli.main(["127.0.0.1", "-p", str(ssh_server), "-o", str(tmp_path / "d")])
    assert code == 2
    assert "rapport" in capsys.readouterr().err.lower()


def test_cve_crash_keeps_reports(ssh_server, tmp_path, monkeypatch):
    class Boom:
        def __init__(self, api_key, cache_dir):
            pass

        def pairs_for(self, product):
            return [("openbsd", "openssh")]

        def lookup(self, service):
            raise KeyError("id")

    monkeypatch.setattr(cli, "NvdClient", Boom)
    code = cli.main(["127.0.0.1", "-p", str(ssh_server), "-o", str(tmp_path / "r"), "--cve"])
    assert code == 0
    data = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert data["hosts"] and data["warnings"]


def test_default_report_goes_to_dated_folder(ssh_server, tmp_path, monkeypatch, capsys):
    import re

    monkeypatch.chdir(tmp_path)
    assert cli.main(["127.0.0.1", "-p", str(ssh_server)]) == 0
    files = sorted(p.name for p in (tmp_path / "rapports").iterdir())
    assert len(files) == 2
    assert re.fullmatch(r"rapport-\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\.html", files[0])
    assert files[1] == files[0].replace(".html", ".json")
    # Le chemin complet est affiché pour retrouver le rapport facilement.
    assert str(tmp_path / "rapports" / files[0]) in capsys.readouterr().err


def test_two_scans_same_second_do_not_overwrite(ssh_server, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["127.0.0.1", "-p", str(ssh_server)]) == 0
    assert cli.main(["127.0.0.1", "-p", str(ssh_server)]) == 0
    assert len(list((tmp_path / "rapports").glob("*.html"))) == 2
