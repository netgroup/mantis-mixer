# MANTIS - Labelled Network Trace Mixer 
This program creates a labelled network dataset, consisting of a PCAP file containing packets and a CSV file with labels for those packets. For example, a dataset might include network traffic where some packets are tagged as malware-generated.

The mixer works by combining different existing labelled network datasets into a single dataset, based on user-defined parameters. It can also perform preprocessing, such as changing IP/MAC addresses or adjusting starting times.


## Install

Python 3.5 or higher

```shell
$ pip install -r requirements.txt
```

## Usage


### 1. Specify the repositories to mix
Edit 'repositories.txt' to include the URLs of repository descriptors (one per line). 
A repository descriptor is a YAML file describing a labelled network dataset in a defined format. 
Each repository may contain multiple traces and labels.

### 2. Specify how to mix
Run the mixer without arguments:

```shell
$ python main.py
```

An interactive wizard will guide you through creating a mixing configuration file. You will choose:

 - Which traces to include from those in 'repositories.txt'

 - Whether and by how much to delay traces during final composition

 - Whether to preprocess packets by modifying IP/MAC addresses of the infected machine and gateway

The result is a 'config.yaml' file — the blueprint for the final labelled trace.


### 3. Generate the mixed trace

Run the mixer with the configuration file:

```shell
$ python main.py config.yaml
```


This will produce the PCAP and CSV files in the `output` directory according to the configuration.


## Configuration File Example
You can edit the configuration file manually for finer control:

```yaml
output_label: output/output.csv
output_pcap: output/output.pcap
traces:
- meta:
    gateway_ip_address: 192.168.1.1
    gateway_mac_address: 00:50:56:8c:16:64
    infected_ip_address: 192.168.1.52
    infected_mac_address: 00:50:56:8c:8a:4a
  name: trojan.zusy/quzva
  preprocess:
    change_ip:
      gateway_ip_address: 1.2.3.4
      infected_ip_address: 1.2.3.4
    change_mac:
      gateway_mac_address: '11:11:11:22:22:22'
      infected_mac_address: 00:00:00:11:11:22
  start_at: 740
  uri: https://raw.githubusercontent.com/netgroup/virussign_traces/main/traces/virussign.com_5804edbdbb8ba927545470d3a50f25f9.pcap
```
