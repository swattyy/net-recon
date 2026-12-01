#!/usr/bin/env python3
"""net-recon - Network Reconnaissance Scanner for lab/educational use."""

import argparse
import ipaddress
import json
import math
import socket
import subprocess
import sys
import platform
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from datetime import datetime

from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn

BANNER = r"""
                 __
   ____   ___  / /_      ________  _________  ____
  / __ \ / _ \/ __/_____/ ___/ _ \/ ___/ __ \/ __ \
 / / / //  __/ /_/_____/ /  /  __/ /__/ /_/ / / / /
/_/ /_/ \___/\__/     /_/   \___/\___/\____/_/ /_/
                                        v1.0.0
"""

COMMON_PORTS: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 135: "RPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}

console = Console()


@dataclass
class PortResult:
    port: int
    service: str
    state: str


@dataclass
class HostResult:
    ip: str
    status: str
    open_ports: list[PortResult]


def ping_host(ip: str, timeout: float) -> bool:
    is_windows = platform.system().lower() == "windows"
    param = "-n" if is_windows else "-c"
    timeout_flag = "-w" if is_windows else "-W"
    # Windows -w takes milliseconds. Linux -W takes seconds; round up so a
    # sub-second timeout becomes 1 rather than 0.
    if is_windows:
        timeout_val = str(max(1, round(timeout * 1000)))
    else:
        timeout_val = str(max(1, math.ceil(timeout)))
    try:
        result = subprocess.run(
            ["ping", param, "1", timeout_flag, timeout_val, str(ip)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout + 2,
        )
        return result.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def scan_port(ip: str, port: int, timeout: float) -> PortResult:
    service = COMMON_PORTS.get(port, "Unknown")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((str(ip), port)) == 0:
                return PortResult(port=port, service=service, state="open")
    except (socket.error, OSError):
        pass
    return PortResult(port=port, service=service, state="closed")


def scan_host(ip: str, timeout: float) -> HostResult:
    open_ports: list[PortResult] = []

    with ThreadPoolExecutor(max_workers=len(COMMON_PORTS)) as executor:
        futures = {
            executor.submit(scan_port, ip, port, timeout): port
            for port in COMMON_PORTS
        }
        for future in as_completed(futures):
            result = future.result()
            if result.state == "open":
                open_ports.append(result)

    open_ports.sort(key=lambda p: p.port)
    return HostResult(ip=str(ip), status="up", open_ports=open_ports)


def resolve_targets(target: str) -> list[str]:
    try:
        network = ipaddress.ip_network(target, strict=False)
        if network.num_addresses > 1:
            return [str(ip) for ip in network.hosts()]
        return [str(network.network_address)]
    except ValueError:
        try:
            ipaddress.ip_address(target)
            return [target]
        except ValueError:
            console.print(f"[red]Error:[/red] Invalid target: {target}")
            sys.exit(1)


def discover_hosts(targets: list[str], timeout: float) -> list[str]:
    live_hosts: list[str] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task(
            f"Discovering hosts (0/{len(targets)})...", total=len(targets)
        )

        with ThreadPoolExecutor(max_workers=50) as executor:
            futures = {
                executor.submit(ping_host, ip, timeout): ip for ip in targets
            }
            completed = 0
            for future in as_completed(futures):
                ip = futures[future]
                completed += 1
                if future.result():
                    live_hosts.append(ip)
                progress.update(
                    task,
                    advance=1,
                    description=f"Discovering hosts ({completed}/{len(targets)})...",
                )

    return sorted(live_hosts, key=lambda x: ipaddress.ip_address(x))


def display_results(results: list[HostResult]) -> None:
    for host in results:
        table = Table(
            title=f"\n{host.ip} - Host is UP",
            title_style="bold green",
            show_header=True,
            header_style="bold cyan",
        )
        table.add_column("Port", style="white", width=8)
        table.add_column("State", style="green", width=10)
        table.add_column("Service", style="yellow", width=15)

        if host.open_ports:
            for port in host.open_ports:
                table.add_row(str(port.port), port.state, port.service)
        else:
            table.add_row("-", "-", "No open ports found")

        console.print(table)


def export_results(results: list[HostResult], output_path: str) -> None:
    data = {
        "scan_time": datetime.now().isoformat(),
        "hosts_scanned": len(results),
        "results": [asdict(host) for host in results],
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    console.print(f"\n[green]Results exported to {output_path}[/green]")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="net-recon - Network Reconnaissance Scanner",
        epilog="For authorized testing and educational use only.",
    )
    parser.add_argument(
        "target",
        help="Target IP address or subnet (e.g. 192.168.1.0/24 or 10.0.0.1)",
    )
    parser.add_argument(
        "--timeout", "-t",
        type=float,
        default=1.0,
        help="Connection timeout in seconds (default: 1.0)",
    )
    parser.add_argument(
        "--output", "-o",
        type=str,
        help="Export results to JSON file",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    console.print(f"[bold cyan]{BANNER}[/bold cyan]")
    console.print(f"[dim]Target:[/dim]   {args.target}")
    console.print(f"[dim]Timeout:[/dim]  {args.timeout}s")
    console.print(f"[dim]Started:[/dim]  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    console.print()

    targets = resolve_targets(args.target)
    console.print(f"[cyan]Scanning {len(targets)} address(es)...[/cyan]\n")

    live_hosts = discover_hosts(targets, args.timeout)

    if not live_hosts:
        console.print("[yellow]No live hosts found.[/yellow]")
        sys.exit(0)

    console.print(f"\n[green]Found {len(live_hosts)} live host(s). Scanning ports...[/green]\n")

    results: list[HostResult] = []
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Scanning ports...", total=len(live_hosts))
        for ip in live_hosts:
            progress.update(task, description=f"Scanning {ip}...")
            result = scan_host(ip, args.timeout)
            results.append(result)
            progress.advance(task)

    display_results(results)

    total_open = sum(len(h.open_ports) for h in results)
    console.print(f"\n[bold]Scan complete:[/bold] {len(results)} host(s), {total_open} open port(s)")

    if args.output:
        export_results(results, args.output)


if __name__ == "__main__":
    main()
