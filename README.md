# MANTIS - Labelled Network Trace Mixer 
This program will create a labelled network dataset (pcap + csv) mixing different network traces.

## Install

Python 3.5 or higher

```shell
$ pip install -r requirements.txt
```

## Usage
The program operates in two modes of operation.

#### Creation of the configuration file

If it is launched without parameters then it will present the user with a screen for creating a configuration file.
The configuration file contains the blueprint of the track that will be created.
The user will be able to choose: 
 - which traces to include from those in the repositories indicated in 'repositories.txt'
 - whether and by how much to delay the tracks during the composition of the final track
 - whether to pre-process the packets by going to modify IP and MAC addresses of the infected machine and the Internet gateway

```shell
$ python main.py
```

#### Creation of the trace
The second mode, on the other hand, involves creating the network trace with its label file in the `output` directory. 
Output data will be generated according to the configuration setup. The program will have to be launched by passing the previously created trace as a parameter.

```shell
$ python main.py config.yaml
```



## Details
The configuration is passed is a YAML file with the following structure.
There is no need to create it manually since this program, if executed without any parameters, generates a valid config file.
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
