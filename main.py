import typer
from scapy.all import rdpcap, wrpcap, IP, IPv6, TCP, UDP, Ether
import requests
import ipaddress
import hashlib
import yaml
import json
import random
import segno
from rich import print
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from typing_extensions import Annotated
from typing import Optional, Dict, List, Any
from rich.progress import track
import os
import time
from beaupy import confirm, prompt, select, select_multiple
from beaupy.spinners import *
from rich.console import Console


DOWNLOAD_FOLDER = 'download'
OUTPUT_FOLDER = 'output'
RAW_GITHUB_URL = 'https://raw.githubusercontent.com/'
LFS_GITHUB_URL = 'https://media.githubusercontent.com/media/'
LFS_POINTER_PREFIX = b'version https://git-lfs.github.com/spec/'

console = Console()


def short_hash(trace: Dict[str, Any]) -> str:
    """Get first 7 chars of trace_sha256 hash, like git."""
    return trace.get('trace_sha256', '')[:7]


def print_summary(ordered_packets_with_labels: List[tuple]):
    """
    Print a simple summary table: packet counts by label and total packets.
    """
    counts: Dict[str, int] = {}
    for _, label in ordered_packets_with_labels:
        counts[label] = counts.get(label, 0) + 1

    table = Table(title="Summary")
    table.add_column("Trace", justify="left", style="cyan", no_wrap=True)
    table.add_column("Packets", justify="right", style="green")

    total = 0
    for label, cnt in sorted(counts.items(), key=lambda x: x[0].lower()):
        table.add_row(label, str(cnt))
        total += cnt
    table.add_row("[bold]TOTAL[/bold]", f"[bold]{total}[/bold]")

    console.print(table)


def check_trace_hash(filepath: str, expected_sha256: str) -> None:
    """Warn if the file does not match the trace_sha256 of its descriptor."""
    if not expected_sha256:
        return
    with open(filepath, 'rb') as f:
        actual_sha256 = hashlib.sha256(f.read()).hexdigest()
    if actual_sha256 != expected_sha256.strip().lower():
        print(f"[yellow]Warning: SHA-256 of[/yellow] {filepath} [yellow]does not match its trace_sha256[/yellow]")


def is_lfs_pointer(filepath: str) -> bool:
    """Tell whether the file is a Git LFS pointer instead of a real capture."""
    with open(filepath, 'rb') as f:
        return f.read(len(LFS_POINTER_PREFIX)) == LFS_POINTER_PREFIX


def download(uri: str) -> bytes:
    """
    Download a file. GitHub raw URLs return only a pointer for files stored
    with Git LFS: in that case, fetch the real file from the LFS URL.
    """
    r = requests.get(uri, allow_redirects=True, timeout=30)
    r.raise_for_status()
    if r.content.startswith(LFS_POINTER_PREFIX) and uri.startswith(RAW_GITHUB_URL):
        r = requests.get(uri.replace(RAW_GITHUB_URL, LFS_GITHUB_URL, 1), allow_redirects=True, timeout=30)
        r.raise_for_status()
    if r.content.startswith(LFS_POINTER_PREFIX):
        raise ValueError("the server returned a Git LFS pointer instead of the file")
    return r.content


def get_trace_file(uri: str) -> Optional[str]:
    """
    Return a local file path for the given trace.
    If uri is HTTP(S), download it once into DOWNLOAD_FOLDER.
    The local name includes a hash of the full URL, because different traces
    can share the same file name (e.g. .../clean.pcap).
    If it is already a local path, return it if it exists.
    """
    os.makedirs(DOWNLOAD_FOLDER, exist_ok=True)

    # Remote URL
    if uri.startswith("http"):
        url_hash = hashlib.sha256(uri.encode()).hexdigest()[:16]
        filename = f"{url_hash}-{uri.split('/')[-1] or 'trace.pcap'}"
        filepath = os.path.join(DOWNLOAD_FOLDER, filename)
        if os.path.exists(filepath) and not is_lfs_pointer(filepath):
            print(f"[green]Opening[/green] [italic]{filepath}[/italic]")
            return filepath
        try:
            print(f"[green]Downloading[/green] [italic]{uri}[/italic] to {filepath}")
            content = download(uri)
            with open(filepath, 'wb') as f:
                f.write(content)
            return filepath
        except Exception as e:
            print(f"[red]Download failed[/red] for {uri}: {e}")
            return None

    # Local file path
    if os.path.exists(uri):
        print(f"[green]Opening[/green] [italic]{uri}[/italic]")
        return uri

    print(f"[red]Unknown resource location[/red] {uri}")
    return None


def apply_preprocess(packet, meta: Dict[str, Any], preprocess_config: Dict[str, Any]):
    """
    Apply preprocess functions to the packet based on config.
    Supports change_ip and change_mac for both IPv4 and IPv6.
    Recomputes checksums after edits.
    """

    def touch_checksums(pkt):
        # IPv4
        if pkt.haslayer(IP):
            if hasattr(pkt[IP], "chksum"):
                del pkt[IP].chksum
        # IPv6 has no header checksum
        if pkt.haslayer(TCP) and hasattr(pkt[TCP], "chksum"):
            del pkt[TCP].chksum
        if pkt.haslayer(UDP) and hasattr(pkt[UDP], "chksum"):
            del pkt[UDP].chksum
        return pkt

    def change_ip_v4(pkt, old_ip: str, new_ip: str):
        if pkt.haslayer(IP):
            if pkt[IP].src == old_ip:
                pkt[IP].src = new_ip
            if pkt[IP].dst == old_ip:
                pkt[IP].dst = new_ip
        return touch_checksums(pkt)

    def change_ip_v6(pkt, old_ip: str, new_ip: str):
        if pkt.haslayer(IPv6):
            if pkt[IPv6].src == old_ip:
                pkt[IPv6].src = new_ip
            if pkt[IPv6].dst == old_ip:
                pkt[IPv6].dst = new_ip
        return touch_checksums(pkt)

    def change_mac(pkt, old_mac: str, new_mac: str):
        if pkt.haslayer(Ether):
            if pkt[Ether].src.lower() == old_mac.lower():
                pkt[Ether].src = new_mac
            if pkt[Ether].dst.lower() == old_mac.lower():
                pkt[Ether].dst = new_mac
        return pkt

    for key, value in preprocess_config.items():
        if key == "change_ip":
            old_inf = meta.get("infected_ip_address")
            old_gw = meta.get("gateway_ip_address")
            new_inf = value.get("infected_ip_address")
            new_gw = value.get("gateway_ip_address")
            if old_inf and new_inf:
                packet = change_ip_v4(packet, old_inf, new_inf)
                packet = change_ip_v6(packet, old_inf, new_inf)
            if old_gw and new_gw:
                packet = change_ip_v4(packet, old_gw, new_gw)
                packet = change_ip_v6(packet, old_gw, new_gw)
        elif key == "change_mac":
            old_inf = meta.get("infected_mac_address")
            old_gw = meta.get("gateway_mac_address")
            new_inf = value.get("infected_mac_address")
            new_gw = value.get("gateway_mac_address")
            if old_inf and new_inf:
                packet = change_mac(packet, old_inf, new_inf)
            if old_gw and new_gw:
                packet = change_mac(packet, old_gw, new_gw)

    return packet


def read_config(config_file: str) -> Optional[Dict[str, Any]]:
    """
    Read the configuration YAML file.
    """
    try:
        with open(config_file, "r") as stream:
            return yaml.safe_load(stream)
    except Exception as exc:
        print(f"[red]Failed to read config[/red] {config_file}: {exc}")
        return None


def load_repo_descriptors() -> Dict[str, List[Dict[str, Any]]]:
    """
    Load the descriptors of the repositories listed in repositories.txt.
    Returns a dict: {repo_url: [trace_dict, ...], ...}
    For each trace, if trace_uri is relative, expand it using the repo base URL.
    """
    repo_data: Dict[str, List[Dict[str, Any]]] = {}
    if not os.path.exists("repositories.txt"):
        print("[yellow]repositories.txt not found. Skipping repository loading.[/yellow]")
        return repo_data

    print("Downloading the repository descriptor")
    with open("repositories.txt", "r") as repos:
        lines = [ln.split('#')[0].strip() for ln in repos.readlines() if ln.split('#')[0].strip()]
        for repo_url in track(lines, description="Processing..."):
            try:
                print(repo_url)
                r = requests.get(repo_url, allow_redirects=True, timeout=30)
                r.raise_for_status()
                repo_config = yaml.safe_load(r.text)

                if not repo_config or 'traces' not in repo_config:
                    print(f"[yellow]No 'traces' in repo config[/yellow] {repo_url}")
                    continue

                traces = repo_config['traces']
                # Normalize trace_uri to absolute URLs
                for trace in traces:
                    uri = trace.get('trace_uri')
                    if isinstance(uri, str) and not uri.startswith("http"):
                        base = "/".join(repo_url.split('/')[:-1])
                        trace['trace_uri'] = f"{base}/{uri}"

                repo_data[repo_url] = traces

            except yaml.YAMLError as exc:
                print(f"[red]YAML error[/red] for {repo_url}: {exc}")
                continue
            except Exception as exc:
                print(f"[red]Error[/red] fetching {repo_url}: {exc}")
                continue

    return repo_data


def create_conf_file() -> Dict[str, Any]:
    """
    Interactive creation of a configuration file.
    Lets the user pick traces from loaded repositories.
    Lets the user pick an overlap mode and computes start times accordingly.
    Optionally lets the user rewrite victim and gateway IP/MACs.
    """
    repo_data = load_repo_descriptors()

    victim_ip = None
    victim_mac = None
    gateway_ip = None
    gateway_mac = None

    def get_ip_address(msg: str) -> str:
        while True:
            address = prompt(msg)
            try:
                ipaddress.ip_address(address)
                return address
            except ValueError:
                pass  # re-prompt

    def get_mac_address(msg: str) -> str:
        while True:
            address = prompt(msg)
            if isinstance(address, str) and len(address) == 17 and address.count(":") == 5:
                return address
            # re-prompt

    # IP/MAC remap
    if confirm("Do you want to change IP and MAC addresses of the packets of the traces?"):
        victim_ip = get_ip_address("Enter the victim IP address")
        victim_mac = get_mac_address("Enter the victim MAC address")
        gateway_ip = get_ip_address("Enter the gateway IP address")
        gateway_mac = get_mac_address("Enter the gateway MAC address")

    conf_file_name = "config.yaml"
    traces: List[Dict[str, Any]] = []

    # Let the user select traces from each repository
    for repo_url, traces_list in repo_data.items():
        console.print(Panel(f"Select traces from repository:\n[italic]{repo_url}[/italic]"))
        if not traces_list:
            continue
        items = select_multiple(
            traces_list,
            lambda t: f"{t.get('trace_name', '(unnamed trace)')} ({short_hash(t)})",
            pagination=True,
            page_size=12,
            cursor_style="red"
        )
        traces.extend(items)

    if not traces:
        print("[yellow]No traces selected. Nothing to do.[/yellow]")
        return {}

    # Ask desired overlap level and compute starts
    overlap_choice = select(
        ["Low overlap", "High overlap", "All at once"],
        cursor_style="red",
        return_index=False
    )

    def compute_starts(selected_traces: List[Dict[str, Any]], mode: str) -> List[float]:
        """
        Compute start_at for each selected trace based on desired overlap.
        Uses first_packet_ts and last_packet_ts from repository entries.
        Returns a list of start times aligned with selected_traces order.
        """
        durations: List[float] = []
        for t in selected_traces:
            try:
                first_ts = float(t.get("first_packet_ts", 0.0))
                last_ts = float(t.get("last_packet_ts", 0.0))
                d = max(0.0, last_ts - first_ts)
            except Exception:
                d = 0.0
            durations.append(d)

        n = len(selected_traces)
        if n == 0:
            return []

        if mode == "All at once":
            return [0.0] * n

        starts = [0.0] * n

        if mode == "Low overlap":
            # small overlap: next trace starts when previous is at 90% of its duration
            for i in range(1, n):
                starts[i] = starts[i - 1] + durations[i - 1] * 0.9
            return starts

        if mode == "High overlap":
            # heavy overlap: distribute starts within half of the longest duration
            max_d = max(durations) if any(durations) else 0.0
            span = max(1.0, max_d * 0.5)
            if n == 1:
                return [0.0]
            step = span / (n - 1)
            for i in range(n):
                starts[i] = i * step
            return starts

        # fallback
        return [0.0] * n

    starts = compute_starts(traces, overlap_choice)

    # Build final config
    config_data: Dict[str, Any] = {
        "output_pcap": f"{OUTPUT_FOLDER}/output.pcap",
        "output_label": f"{OUTPUT_FOLDER}/output.csv",
        "version": 1.0,
        "traces": [],
    }

    for idx, trace in enumerate(traces):
        d = {
            "name": trace.get("trace_name", f"trace_{idx+1}"),
            "trace_sha256": trace.get("trace_sha256", ""),
            "uri": trace.get("trace_uri"),
            "start_at": float(starts[idx]) if idx < len(starts) else 0.0,
            "meta": {
                "infected_mac_address": trace.get("infected_mac_address"),
                "infected_ip_address": trace.get("infected_ip_address"),
                "gateway_mac_address": trace.get("gateway_mac_address"),
                "gateway_ip_address": trace.get("gateway_ip_address"),
            },
            "preprocess": {}
        }
        if victim_ip:
            d["preprocess"] = {
                "change_ip": {
                    "infected_ip_address": victim_ip,
                    "gateway_ip_address": gateway_ip,
                },
                "change_mac": {
                    "infected_mac_address": victim_mac,
                    "gateway_mac_address": gateway_mac,
                }
            }
        config_data["traces"].append(d)

    # Write configuration file
    with open(conf_file_name, "w") as f:
        yaml.dump(config_data, f)

    console.print(f"{conf_file_name} has been created")
    console.print(Panel(f"Now launch: [red]python main.py {conf_file_name}[/red]"))
    return config_data


def compose_trace(conf_file: str):
    """
    Compose a trace from the configuration file:
    1) Load each selected pcap
    2) Apply preprocess
    3) Shift timestamps according to start_at
    4) Merge and sort packets
    5) Write output pcap and label CSV
    """
    config = read_config(conf_file)
    if not config:
        return

    output_buffer: List[tuple] = []
    output_pcap = config.get("output_pcap", os.path.join(OUTPUT_FOLDER, "output.pcap"))
    output_label = config.get("output_label", os.path.join(OUTPUT_FOLDER, "output.csv"))

    for trace_config in config.get('traces', []):
        capture_path = get_trace_file(trace_config.get('uri', ''))
        if not capture_path:
            print(f"[yellow]Skipping trace with invalid URI[/yellow] {trace_config.get('uri')}")
            continue
        check_trace_hash(capture_path, trace_config.get('trace_sha256') or '')

        start_at = float(trace_config.get("start_at", 0.0))
        label = f"{trace_config.get('name', 'unknown')}-{short_hash(trace_config)}"
        meta = trace_config.get("meta", {})
        preprocesses_config = trace_config.get("preprocess", {})  # dict, not list

        try:
            packets = rdpcap(capture_path)
        except Exception as e:
            print(f"[red]Failed to read pcap[/red] {capture_path}: {e}")
            continue

        first_packet_time = packets[0].time if packets else 0.0
        print(f"Number of packets read: {len(packets)}")

        for packet in track(packets, description=f"Processing packets for {label}..."):
            # apply preprocess and use the returned packet
            packet = apply_preprocess(packet, meta, preprocesses_config)
            # shift timestamps
            packet.time = float(packet.time) + start_at - float(first_packet_time)
            # collect
            output_buffer.append((packet, label))

    # Reorder by time and write
    ordered_packets = sorted(output_buffer, key=lambda d: d[0].time)
    os.makedirs(OUTPUT_FOLDER, exist_ok=True)

    wrpcap(output_pcap, (pkt for pkt, _ in ordered_packets))

    # Write labels
    with open(output_label, "w") as f:
        for _, label in ordered_packets:
            f.write(f"{label}\n")

    # Print summary
    print_summary(ordered_packets)

    # Print final panel and SHA256 ID + QR
    print(Panel(
        f"[bold red]➤[/bold red] Network trace created in {output_pcap}\n"
        f"[bold red]➤[/bold red] Labels available in {output_label}",
        title="Your trace is [bold red]done![/bold red]",
        subtitle="Thank you"
    ))

    digest = hashlib.sha256(open(output_pcap, 'rb').read()).hexdigest()
    qr_code_filename = os.path.join(OUTPUT_FOLDER, "trace_id.png")
    print(f"Describe your trace with the ID: [blue italic]{digest}[/blue italic] or with the QR code in [green italic]{qr_code_filename}[/green italic]")
    segno.make_qr(digest).save(qr_code_filename, scale=5)


def main(
        conf_file: Annotated[Optional[str], typer.Argument()] = None
):
    if conf_file:
        compose_trace(conf_file)
    else:
        create_conf_file()


if __name__ == "__main__":
    typer.run(main)
