from scapy.all import *
import requests
import hashlib
import yaml

DATA_FOLDER = 'data'
packet_buffer = []
packet_buffer_len = 1000

#read configuration from file
with open("conf.yaml") as stream:
    try:
        config = yaml.safe_load(stream)
        #print(config)
    except yaml.YAMLError as exc:
        print(exc)



def get_trace_file(capture):
    """
    Return the file of the trace.
    Download from the URL if it is a URL, otherwise return the opened file
    """
    filepath = os.path.join(DATA_FOLDER, capture)
    # if it is a url
    if capture.startswith("http") and os.file.exists(capture):
        # download the file
        print(f"downloading the file {capture} to {filepath}")  
        # download the file to the data folder
        r = requests.get(capture, allow_redirects=True)
        open(filepath, 'wb').write(r.content)
        return open(filepath, 'rb')
    else:
        # if it is a local file
        if os.path.exists(filepath):
            print(f"opening the file {filepath}")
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

# read traces from the sources
for trace in config['traces']:
    capture = get_trace_file(trace["capture"])
    start_at = trace.get("start_at", 0)

    # get the preprocess functions
    preprocess_functions = trace.get("preprocess", [])
    preprocess_to_apply = []
    for preprocess_function in preprocess_functions:
        try:
            preprocess_to_apply.append(config['preprocess'][preprocess_function])
        except KeyError as e:
            print(f"Preprocess {preprocess_function} is not defined in the configuration")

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
            #if len(packet_buffer) > packet_buffer_len:
            #    # save the packets to a file
            #    wrpcap(config['output_pcap'], packet_buffer, append=True)
            #    packet_buffer = []

        # save the packets to a file
        #wrpcap(config['output_pcap'], packet_buffer, append=True)
        #packet_buffer = []

# re-order the trace
o=sorted(packet_buffer, key=lambda ts: ts.time)
wrpcap(config['output_pcap'], o)


# print a summary (can we produce a unique ID for a mixture?)   
        
# compute SHA1 of the trace
digest = hashlib.sha1(open(config['output_pcap'], 'rb').read()).hexdigest()
print(f"SHA1 of the trace: {digest}")



