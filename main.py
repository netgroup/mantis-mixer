import typer
from scapy.all import *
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
from typing import Optional
from rich.progress import track
import os
import time
from beaupy import confirm, prompt, select, select_multiple
from beaupy.spinners import *
from rich.console import Console


DOWNLOAD_FOLDER = 'download'
OUTPUT_FOLDER = 'output'

console = Console()

def print_summary(data):
    table = Table(title="Summary")
    table.add_column("Trace", justify="right", style="cyan", no_wrap=True)
    #table.add_column("packets", style="magenta")
    table.add_column("packets", justify="right", style="green")

    console = Console()
    console.print(table)


def get_trace_file(uri):
    """
    Return the file of the trace.
    Download from the URL if it is a URL, otherwise return the opened file
    """
    # create a folder if not exists
    if not os.path.exists(DOWNLOAD_FOLDER):
        os.makedirs(DOWNLOAD_FOLDER)
    filename = uri.split('/')[-1]
    filepath = os.path.join(DOWNLOAD_FOLDER, filename)
    if os.path.exists(filepath):
            print(f"[green]Opening[/green] [italic]{filepath}[/italic]")
            return open(filepath, 'rb')
    elif uri.startswith("http"):
        # download the file
        print(f"[green]Downloading[/green] [italic]{uri}[/italic] to {filepath}")  
        # download the file to the data folder
        r = requests.get(uri, allow_redirects=True)
        with open(filepath, 'wb') as f:
            f.write(r.content)
        return open(filepath, 'rb')
    else:
        print(f"Unknown resource location {uri}")
        return None
        
def apply_preprocess(packet, meta, preprocess_config):
    """
    Apply the preprocess functions to the packet
    Receive the packet, meta information about the trace and the preprocess configuration
    """
    def change_IP(packet, old_ip, new_ip):
        if packet.haslayer(IP):
            if packet[IP].src == old_ip:
                packet[IP].src = new_ip
            if packet[IP].dst == old_ip:
                packet[IP].dst = new_ip
        return packet
    def change_MAC(packet, old_mac, new_mac):
        if packet.haslayer(Ether):
            if packet[Ether].src == old_mac:
                packet[Ether].src = new_mac
            if packet[Ether].dst == old_mac:
                packet[Ether].dst = new_mac
        return packet
    
    packet_changed = False

    for key, value in preprocess_config.items():
        if key == "change_ip":
            packet = change_IP(packet, meta["infected_ip_address"], value["infected_ip_address"])
            packet = change_IP(packet, meta["gateway_ip_address"], value["gateway_ip_address"])
            packet_changed = True
        if key == "change_mac":   
            packet = change_MAC(packet, meta["infected_mac_address"], value["infected_mac_address"])
            packet = change_MAC(packet, meta["gateway_mac_address"], value["gateway_mac_address"])
            packet_changed = True
        
        # Scapy recalculates if you delete checksum fields
        if packet_changed and packet.haslayer(IP):
            del packet[IP].chksum
            if packet.haslayer(TCP): del packet[TCP].chksum
            if packet.haslayer(UDP): del packet[UDP].chksum
    return packet


def read_config(config_file):
    """
    Read the configuration file
    """
    with open(config_file) as stream:
        try:
            config = yaml.safe_load(stream)
            return config
        except yaml.YAMLError as exc:
            #print(exc)
            return None


def load_repo_descriptors():
    """
    Load the descriptors of the repositories
    """
    repo_data = {}
    with open("repositories.txt") as repos:
        print("Downloading the repository descriptor")
        for repo_url in track(repos.readlines(), description="Processing..."):
            print(repo_url)
            # download the file 
            
            r = requests.get(repo_url.strip(), allow_redirects=True)
            # get the yaml
            try:
                repo_config = yaml.safe_load(r.text)
                for trace in repo_config['traces']:
                    if not trace['trace_uri'].startswith("http"):
                        # add the base url
                        trace['trace_uri'] = "/".join(repo_url.split('/')[:-1]) + '/' + trace['trace_uri']
                        # print(f"Updated trace URI: {trace['trace_uri']}")
                repo_data[repo_url] = repo_config
            except yaml.YAMLError as exc:
                print(exc)
                return None
    return repo_data


def create_conf_file():
    """
    Create a configuration file
    """
    repo_data = load_repo_descriptors()
    max_delay = 0
    victim_ip = None
    victim_mac = None
    gateway_ip = None
    gateway_mac = None

    

    def get_ip_address(msg):
        is_valid = False
        while not is_valid:
            address = prompt(msg)
            try:
                ipaddress.ip_address(address)
                is_valid = True
            except ValueError:
                is_valid = False
        return address


    def get_mac_address(msg):
        """Check if the MAC address is valid"""
        is_valid = False
        while not is_valid:
            address = prompt(msg)
            if len(address) == 17 and address.count(":") == 5:
                is_valid = True
            else:
                is_valid = False
        return address
    
        

    if confirm("Do you want the traces to start after a random time?"):
        console.print("Each trace will start after a random time between 0 and the maximum delay in seconds.")
        max_delay = prompt("Enter the maximum delay in seconds", target_type=int)
    if confirm("Do you want to change IP and MAC addresses of the packets of the traces?"):
        victim_ip = get_ip_address("Enter the victim IP address")
        victim_mac = get_mac_address("Enter the victim MAC address")
        gateway_ip = get_ip_address("Enter the gateway IP address")
        gateway_mac = get_mac_address("Enter the gateway MAC address")


    conf_file_name = "config.yaml"
    traces = []
    for repo_url, repo_config in repo_data.items():
        console.print(Panel(f"Select the traces from the repository [italic]{repo_config}[/italic]"))
        # Choose one item from a list
        items = select_multiple(repo_config, lambda repo: repo['trace_name'], pagination=True, page_size=12, cursor_style="red")
        traces.extend(items)
    config_data = {
        "output_pcap": f"{OUTPUT_FOLDER}/output.pcap",
        "output_label": f"{OUTPUT_FOLDER}/output.csv",
        "version": 1.0,
        "traces": [],
    }

    for trace in traces:
        d = {
            "name": trace["trace_name"],
            "uri": trace["trace_uri"],
            "start_at": random.randint(0, max_delay),
            "meta": {
                "infected_mac_address": trace["infected_mac_address"],
                "infected_ip_address": trace["infected_ip_address"],
                "gateway_mac_address": trace["gateway_mac_address"],
                "gateway_ip_address": trace["gateway_ip_address"],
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
    # write the configuration file
    with open(conf_file_name, "w") as f:
        yaml.dump(config_data, f)   
    console.print(f"{conf_file_name} has been created")

    console.print(Panel(f"Now launch: [red]python main.py {conf_file_name}[/red]"))

    return config_data
            

def compose_trace(conf_file): 
    """
    Compose a trace from the configuration file
    """
    config = read_config(conf_file)
    output_buffer = []
    output_pcap = config.get("output_pcap", os.path.join(OUTPUT_FOLDER, "output.pcap"))
    output_label = config.get("output_label", os.path.join(OUTPUT_FOLDER, "output.csv"))

    for trace_config in config['traces']:
        capture_file = get_trace_file(trace_config['uri'])
        start_at = trace_config.get("start_at", 0)
        label = trace_config.get("name", "unknown")
        meta =  trace_config.get("meta", {})

        # get the list of the preprocess functions and their configuration
        preprocesses_config = trace_config.get("preprocess", {})

        packets = rdpcap(capture_file)
        first_packet_time = packets[0].time if packets else 0
        print(f"Number of packets read: {len(packets)}")

        for packet in track(packets, description=f"Processing packets..."):
            # apply the preprocess functions
            packet = apply_preprocess(packet, meta, preprocesses_config)
            # change the timestamp of the packets   
            packet.time = packet.time + start_at - first_packet_time
            # compose the trace
            output_buffer.append( (packet, label) )

        #packets.summary()  
        
                
    # all the traces have been mixed in the buffer
    # re-order the trace
    ordered_packets = sorted(output_buffer, key=lambda d: d[0].time)
    if not os.path.exists(OUTPUT_FOLDER):
        os.makedirs(OUTPUT_FOLDER)
    wrpcap(output_pcap, map(lambda d: d[0], ordered_packets))
    # write the label file
    with open(output_label, "w") as f:
        for packet, label in ordered_packets:
            f.write(f"{label}\n")

    # print a summary of the trace with SHA1
    print(Panel(f"[bold red]➤[/bold red] Network trace created in {output_pcap}\n[bold red]➤[/bold red] Label available in {output_label}", title="Your trace is [bold red]done![/bold red]", subtitle="Thank you"))


    #print(Panel(f"[bold red]➤[/bold red] Network trace created in {output_pcap}") )
    #print(f"[bold red]➤[/bold red] Label available in {output_label}")

    digest = hashlib.sha1(open(output_pcap, 'rb').read()).hexdigest()
    qr_code_filename = os.path.join(OUTPUT_FOLDER, "trace_id.png")
    print(f"Describe your trace with the ID: [blue italic]{digest}[/blue italic] or with the QR code in [green italic]{qr_code_filename}[/green italic]")
    segno.make_qr(digest).save(qr_code_filename, scale=5)


def main(
        conf_file: Annotated[Optional[str], typer.Argument()] = None
):
    
    if conf_file:
        # create a trace file
        compose_trace(conf_file)
    else:
        # create a configuration file
        create_conf_file()

        

if __name__ == "__main__":
    typer.run(main)