import typer
from scapy.all import *
import requests
import hashlib
import yaml
import segno
from rich import print

DATA_FOLDER = 'data'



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

def main(tracefile: str):
    packet_buffer = []

    #read configuration from file
    config = get_config(tracefile)

    # read traces from the sources
    for trace in config['traces']:
        capture = get_trace_file(trace["capture"])
        start_at = trace.get("start_at", 0)

        # get the list of the preprocess functions and their configuration
        preprocess_to_apply = get_preprocess_functions(
            trace.get("preprocess", []), 
            config['preprocess'] 
        )
        
        if capture:
            packets = rdpcap(capture)
            print(f"Number of packets: {len(packets)}")

            #packets.summary()  
            for packet in packets:
                # apply the preprocess functions
                apply_preprocess(packet, preprocess_to_apply)

                # change the timestamp of the packets   
                packet.time = packet.time + start_at

                # compose the trace
                packet_buffer.append(packet)
                

    # re-order the trace
    ordered_packets = sorted(packet_buffer, key=lambda ts: ts.time)
    wrpcap(config['output_pcap'], ordered_packets)

    # print a summary of the trace with SHA1

    digest = hashlib.sha1(open(config['output_pcap'], 'rb').read()).hexdigest()
    qr_code_filename = "trace_id.png"
    print(f"[bold red]Done![/bold red] Describe your trace with the ID: [blue italic]{digest}[/blue italic] or with the QR code in [green italic]{qr_code_filename}[/green italic]")
    segno.make_qr(digest).save(qr_code_filename, scale=5)

if __name__ == "__main__":
    typer.run(main)