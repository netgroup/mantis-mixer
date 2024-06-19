import typer
from scapy.all import *
import requests
import hashlib
import yaml
import json
import random
import segno
from rich import print
from rich.console import Console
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
        
def apply_preprocess(packet, preprocess_config):
    """
    Apply the preprocess functions to the packet
    """
    # TODO: apply the preprocess functions to the packet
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
            
            r = requests.get(repo_url, allow_redirects=True)
            # get the yaml
            try:
                repo_config = yaml.safe_load(r.text)
                for repo in repo_config:
                    if not repo['trace_uri'].startswith("http"):
                        # add the base url
                        repo['trace_uri'] = "/".join(repo_url.split('/')[:-1]) + '/' + repo['trace_uri']

                repo_data[repo_url] = repo_config
                #print(repo_config)  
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

    if confirm("Do you want to delay the traces?"):
        max_delay = prompt("Enter the maximum delay in seconds", target_type=int)
    if confirm("Do you want to change IP and MAC addresses?"):
        victim_ip = prompt("Enter the victim IP address")
        victim_mac = prompt("Enter the victim MAC address")
        gateway_ip = prompt("Enter the gateway IP address")
        gateway_mac = prompt("Enter the gateway MAC address")


    conf_file_name = "config.yaml"
    traces = []
    for repo_url, repo_config in repo_data.items():
        console.print(f"Select the traces from the repository {repo_url}")
        # Choose one item from a list
        items = select_multiple(repo_config, lambda repo: repo['trace_name'], pagination=True, page_size=30, cursor_style="red")
        traces.extend(items)
    config_data = {
        "output_pcap": f"{OUTPUT_FOLDER}/output.pcap",
        "output_label": f"{OUTPUT_FOLDER}/output.csv",
        "traces": [],
    }

    print(traces)
    for trace in traces:
        d = {
            "name": trace["trace_name"],
            "uri": trace["trace_uri"],
            "start_at": random.randint(0, max_delay),
            "preprocess": {}
        }
        if victim_ip:
            d["preprocess"] = {
                "change_ip": {
                    "type": "change_IP",
                    "infected_ip": victim_ip,
                    "gateway_ip": gateway_ip,
                },
                "change_mac": {
                    "type": "change_MAC",
                    "infected_mac": victim_mac,
                    "gateway_mac": gateway_mac,
                }               
            }
        config_data["traces"].append(d)
    # write the configuration file
    with open(conf_file_name, "w") as f:
        yaml.dump(config_data, f)   
    console.print(f"{conf_file_name} has been created")
    return config_data
            

def compose_trace(conf_file): 
    """
    Compose a trace from the configuration file
    """
    config = read_config(conf_file)
    output_buffer = []
    output_pcap = config.get("output_pcap", os.path.join(OUTPUT_FOLDER, "output.pcap"))
    output_label = config.get("output_csv", os.path.join(OUTPUT_FOLDER, "output.csv"))

    for trace_config in config['traces']:
        capture_file = get_trace_file(trace_config['uri'])
        start_at = trace_config.get("start_at", 0)
        label = trace_config.get("name", "unknown")

        # get the list of the preprocess functions and their configuration
        preprocesses_to_apply = trace_config.get("preprocess", [])

        packets = rdpcap(capture_file)
        print(f"Number of packets read: {len(packets)}")

        for packet in packets:
            # apply the preprocess functions
            for preprocess_config in preprocesses_to_apply:
                apply_preprocess(packet, preprocess_config)
            # change the timestamp of the packets   
            packet.time = packet.time + start_at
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

    digest = hashlib.sha1(open(output_pcap, 'rb').read()).hexdigest()
    qr_code_filename = os.path.join(OUTPUT_FOLDER, "trace_id.png")
    print(f"[bold red]Done![/bold red] Describe your trace with the ID: [blue italic]{digest}[/blue italic] or with the QR code in [green italic]{qr_code_filename}[/green italic]")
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