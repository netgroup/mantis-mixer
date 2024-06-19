# Mescal - Labelled Network Trace Mixer 
This program will create a labelled network dataset (pcap + csv) mixing different network traces.

The labels will identify the malicious packets (originated from malwares) and the legitimate packets (background traffic).

## Install

Python 3.5 or higher

```shell
$ pip install -r requirements.txt
```

## Usage
The trace-mixer program has two modes of operations:

- Setup of the configuration file
- Creation of the trace

#### Setup of the configuration file

If the trace-mixer main program is launched without parameters, it will show an interface for creating a configuration file (by default config.yml).
The configuration file contains the blueprint of the traces that will be created.
The user will be able to choose: 
 - which traces to include from those in the repositories indicated in 'repositories.txt'
 - whether and by how much to delay the traces during the composition of the final trace
 - whether to pre-process the packets changing the IP and MAC addresses of the infected machine and of the Internet gateway

```shell
$ python main.py
```

#### Creation of the trace

If the trace-mixer main program is launched with a configuration file, it creates the network trace with its label file in the `output` directory. 
Output data will be generated according to the configuration setup. The program will be launched using the previously created configuration file as a parameter.

```shell
$ python main.py config.yaml
```

## Details
The configuration is passed is a YAML file with the following structure.
Note that there is no need to create it manually since the main program, if executed without any parameters, generates a valid config file.
However the file can be edited manually for a better control.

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
