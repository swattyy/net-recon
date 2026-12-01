import io
import json
import socket
import subprocess
import sys
from datetime import datetime
from unittest import mock

import pytest
from rich.console import Console

import main


@pytest.fixture
def output(monkeypatch):
    """Send the tool's console output to a plain-text buffer."""
    buf = io.StringIO()
    monkeypatch.setattr(main, "console", Console(file=buf, color_system=None, width=100))
    return buf


def test_common_ports_mapping():
    assert len(main.COMMON_PORTS) == 21
    assert main.COMMON_PORTS[22] == "SSH"
    assert main.COMMON_PORTS[3389] == "RDP"
    assert all(1 <= p <= 65535 for p in main.COMMON_PORTS)


def test_resolve_targets_single_ip():
    assert main.resolve_targets("10.0.0.5") == ["10.0.0.5"]


def test_resolve_targets_slash32():
    assert main.resolve_targets("10.0.0.5/32") == ["10.0.0.5"]


def test_resolve_targets_subnet_excludes_network_and_broadcast():
    hosts = main.resolve_targets("192.168.1.0/30")
    assert hosts == ["192.168.1.1", "192.168.1.2"]


def test_resolve_targets_non_strict_host_bits():
    assert main.resolve_targets("192.168.1.7/30") == ["192.168.1.5", "192.168.1.6"]


def test_resolve_targets_invalid_exits(output):
    with pytest.raises(SystemExit) as exc:
        main.resolve_targets("not-an-ip")
    assert exc.value.code == 1


def _fake_socket(connect_result=None, raises=None):
    sock = mock.MagicMock()
    sock.__enter__.return_value = sock
    if raises:
        sock.connect_ex.side_effect = raises
    else:
        sock.connect_ex.return_value = connect_result
    return sock


def test_scan_port_open():
    sock = _fake_socket(0)
    with mock.patch("main.socket.socket", return_value=sock) as socket_cls:
        result = main.scan_port("127.0.0.1", 22, 0.1)
    assert result == main.PortResult(port=22, service="SSH", state="open")
    socket_cls.assert_called_once_with(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout.assert_called_once_with(0.1)
    sock.connect_ex.assert_called_once_with(("127.0.0.1", 22))


def test_scan_port_closed_and_unknown_service():
    with mock.patch("main.socket.socket", return_value=_fake_socket(111)):
        result = main.scan_port("127.0.0.1", 9999, 0.1)
    assert result.state == "closed"
    assert result.service == "Unknown"


def test_scan_port_socket_error_is_closed():
    with mock.patch("main.socket.socket", return_value=_fake_socket(raises=socket.timeout())):
        assert main.scan_port("127.0.0.1", 80, 0.1).state == "closed"


def test_scan_host_scans_every_common_port_and_sorts_open_ones():
    calls = []

    def fake_scan(ip, port, timeout):
        calls.append((ip, port, timeout))
        state = "open" if port in (443, 22, 3306) else "closed"
        return main.PortResult(port, main.COMMON_PORTS[port], state)

    # Hand results back highest port first so the test proves scan_host sorts them.
    with mock.patch("main.scan_port", side_effect=fake_scan), \
            mock.patch("main.as_completed", side_effect=lambda futures: reversed(list(futures))):
        host = main.scan_host("10.0.0.1", 0.1)

    assert sorted(calls) == [("10.0.0.1", port, 0.1) for port in sorted(main.COMMON_PORTS)]
    assert host == main.HostResult("10.0.0.1", "up", [
        main.PortResult(22, "SSH", "open"),
        main.PortResult(443, "HTTPS", "open"),
        main.PortResult(3306, "MySQL", "open"),
    ])


def test_ping_host_success_and_failure():
    with mock.patch("main.subprocess.run", return_value=mock.Mock(returncode=0)) as run:
        assert main.ping_host("10.0.0.1", 1) is True
    argv = run.call_args.args[0]
    assert argv[0] == "ping"
    assert argv[-1] == "10.0.0.1"
    with mock.patch("main.subprocess.run", return_value=mock.Mock(returncode=1)):
        assert main.ping_host("10.0.0.1", 1) is False


def test_ping_host_timeout_returns_false():
    with mock.patch("main.subprocess.run", side_effect=subprocess.TimeoutExpired("ping", 3)):
        assert main.ping_host("10.0.0.1", 1) is False


@pytest.mark.parametrize("system,timeout,argv", [
    ("Windows", 2, ["ping", "-n", "1", "-w", "2000", "10.0.0.1"]),
    ("Linux", 2, ["ping", "-c", "1", "-W", "2", "10.0.0.1"]),
    # Sub-second timeouts: milliseconds on Windows, rounded up to 1s on Linux (never 0).
    ("Windows", 0.5, ["ping", "-n", "1", "-w", "500", "10.0.0.1"]),
    ("Linux", 0.5, ["ping", "-c", "1", "-W", "1", "10.0.0.1"]),
    ("Linux", 1.5, ["ping", "-c", "1", "-W", "2", "10.0.0.1"]),
])
def test_ping_host_command_per_platform(system, timeout, argv):
    with mock.patch("main.platform.system", return_value=system), \
            mock.patch("main.subprocess.run", return_value=mock.Mock(returncode=0)) as run:
        main.ping_host("10.0.0.1", timeout)
    assert run.call_args.args[0] == argv
    # The subprocess gets a 2-second margin so a hung ping cannot stall discovery.
    assert run.call_args.kwargs["timeout"] == timeout + 2


def test_export_results_writes_json(tmp_path, output):
    hosts = [
        main.HostResult("10.0.0.1", "up", [main.PortResult(22, "SSH", "open")]),
        main.HostResult("10.0.0.2", "up", []),
    ]
    out = tmp_path / "scan.json"
    main.export_results(hosts, str(out))
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["hosts_scanned"] == 2
    assert data["results"][0]["open_ports"][0] == {"port": 22, "service": "SSH", "state": "open"}
    assert data["results"][1] == {"ip": "10.0.0.2", "status": "up", "open_ports": []}
    datetime.fromisoformat(data["scan_time"])


def test_main_passes_fractional_timeout_to_discovery(monkeypatch, output):
    monkeypatch.setattr(sys, "argv", ["main.py", "10.0.0.1", "-t", "0.5"])
    with mock.patch("main.discover_hosts", return_value=[]) as discover:
        with pytest.raises(SystemExit) as exc:
            main.main()
    assert exc.value.code == 0
    discover.assert_called_once_with(["10.0.0.1"], 0.5)
    assert "No live hosts found." in output.getvalue()


def test_main_scans_live_hosts_and_reports_totals(monkeypatch, output, tmp_path):
    out = tmp_path / "scan.json"
    monkeypatch.setattr(sys, "argv", ["main.py", "10.0.0.0/30", "--timeout", "0.25", "-o", str(out)])
    host = main.HostResult("10.0.0.1", "up", [main.PortResult(22, "SSH", "open"), main.PortResult(80, "HTTP", "open")])
    with mock.patch("main.discover_hosts", return_value=["10.0.0.1"]) as discover, \
            mock.patch("main.scan_host", return_value=host) as scan:
        main.main()
    discover.assert_called_once_with(["10.0.0.1", "10.0.0.2"], 0.25)
    scan.assert_called_once_with("10.0.0.1", 0.25)
    text = output.getvalue()
    assert "Found 1 live host(s)" in text
    assert "Scan complete: 1 host(s), 2 open port(s)" in text
    assert json.loads(out.read_text(encoding="utf-8"))["hosts_scanned"] == 1
