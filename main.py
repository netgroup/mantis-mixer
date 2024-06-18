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


DATA_FOLDER = 'data'

console = Console()

def print_summary(data):
    table = Table(title="Summary")
    table.add_column("Trace", justify="right", style="cyan", no_wrap=True)
    #table.add_column("packets", style="magenta")
    table.add_column("packets", justify="right", style="green")

    console = Console()
    console.print(table)


def get_trace_file(capture):
    """
    Return the file of the trace.
    Download from the URL if it is a URL, otherwise return the opened file
    """
    filepath = os.path.join(DATA_FOLDER, capture)
    # if it is a url
    if capture.startswith("http") and os.file.exists(capture):
        # download the file
        print(f"[green]Downloading[/green] [italic]{capture}[/italic] to {filepath}")  
        # download the file to the data folder
        r = requests.get(capture, allow_redirects=True)
        open(filepath, 'wb').write(r.content)
        return open(filepath, 'rb')
    else:
        # if it is a local file
        if os.path.exists(filepath):
            print(f"[green]Opening[/green] [italic]{filepath}[/italic]")
            return open(filepath, 'rb')
        else:
            print(f"File {capture} does not exist")
            return None
        
def apply_preprocess(packet, preprocess_functions):
    """
    Apply the preprocess functions to the packet
    """
    # TODO: apply the preprocess functions to the packet
    return packet


def get_config(config_file):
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

def get_preprocess_functions(preprocess_functions, preprocess_config):
    """
    Return the preprocess functions
    """
    preprocess_to_apply = []
    for preprocess_function in preprocess_functions:
        try:
            preprocess_to_apply.append(preprocess_config[preprocess_function])
        except KeyError as e:
            print(f"Preprocess {preprocess_function} is not defined in the configuration")
    return preprocess_to_apply

def get_label_for_trace(config, metadata):
    """
    Return the label associated with the trace 
    """
    if config.has_key("label"):
        # if labels is given expliclity in the config, take that name
        return config['label']
    elif metadata.has_key("name"):
        # take it from the metadata file
        return metadata['name']
    else:
        # take it from the filename
        filename, _ = os.path.splitext(config["capture"])
        return filename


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
        "output_pcap": "output.pcap",
        "output_label": "output.csv",
        "preprocess": [],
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
    pass

def main(
        conf_file: Annotated[Optional[str], typer.Argument()] = None
):
    
    if conf_file:
        # create a trace file
        compose_trace(conf_file)
    else:
        # create a configuration file
        create_conf_file()


    return 
    buffer = []

    #read configuration from file
    config = get_config(tracefile)

    # read traces from the sources
    for trace_config in config['traces']:
        capture = get_trace_file(trace_config["capture"])
        metadata = json.loads(trace_config["metadata"]) if config.has_key("metadata") else {}
        label = get_label_for_trace(trace_config, metadata)
        start_at = trace_config.get("start_at", 0)

        # get the list of the preprocess functions and their configuration
        preprocess_to_apply = get_preprocess_functions(
            trace_config.get("preprocess", []), 
            config['preprocess'] 
        )
    
        packets = rdpcap(capture)
        print(f"Number of packets: {len(packets)}")

        #packets.summary()  
        for packet in packets:
            # apply the preprocess functions
            apply_preprocess(packet, preprocess_to_apply)

            # change the timestamp of the packets   
            packet.time = packet.time + start_at

            # compose the trace
            buffer.append( (packet, label) )
                
    # all the traces have been mixed in the buffer
    # re-order the trace
    ordered_packets = sorted(buffer, key=lambda d: d[0].time)
    wrpcap(config['output_pcap'], lambda d: d[0])

    # print a summary of the trace with SHA1

    digest = hashlib.sha1(open(config['output_pcap'], 'rb').read()).hexdigest()
    qr_code_filename = "trace_id.png"
    print(f"[bold red]Done![/bold red] Describe your trace with the ID: [blue italic]{digest}[/blue italic] or with the QR code in [green italic]{qr_code_filename}[/green italic]")
    segno.make_qr(digest).save(qr_code_filename, scale=5)

        

if __name__ == "__main__":
    typer.run(main)