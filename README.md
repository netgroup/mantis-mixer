# MANTIS Mixer

[![License: MIT](https://img.shields.io/badge/license-MIT-2ea44f)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-3776ab)](#install)
[![Part of MANTIS](https://img.shields.io/badge/part_of-MANTIS-8250df)](https://github.com/netgroup/mantis-framework)

The MANTIS Mixer creates labeled network traces. You choose malware and background captures from one or more datasets, and it mixes them into one PCAP file and a CSV file with a label for each packet.

![Three traces are chosen from a list and mixed into one labeled trace.](assets/mixer.svg)

The Mixer is part of [MANTIS](https://github.com/netgroup/mantis-framework), a set of tools for generating network traffic datasets from malware samples. You only need the Mixer to use the published datasets: it downloads the captures you choose, and it does not download or run malware.

[Install](#install) · [Create a trace](#create-a-trace) · [Output](#output) · [Configuration file](#configuration-file) · [Add your own traces](#add-your-own-traces)

## Install

You need Python 3.8 or later.

```bash
git clone https://github.com/netgroup/mantis-mixer.git
cd mantis-mixer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On Windows, activate the environment with `.venv\Scripts\activate`.

## Create a trace

### 1. Choose the captures

```bash
python main.py
```

The Mixer loads the list of available captures and asks you:

1. **Whether to change the IP and MAC addresses.** If you answer yes, the infected machine and the gateway get the same addresses in every capture, so the traffic appears to come from one network.
2. **Which captures to include**, one dataset at a time. Use the arrow keys to move, <kbd>Space</kbd> to select, and <kbd>Enter</kbd> to confirm. To skip a dataset, press <kbd>Enter</kbd> without selecting anything.
3. **How much the captures overlap in time:**

| Option | When each capture starts |
| --- | --- |
| Low overlap | When the previous one reaches 90% of its duration |
| High overlap | At regular intervals within half the duration of the longest capture |
| All at once | All at the beginning |

Your choices are saved in `config.yaml`, replacing any previous file with that name.

### 2. Generate the trace

```bash
python main.py config.yaml
```

The Mixer downloads the captures it needs and keeps them in `download/`, so it does not download them again next time. If a capture cannot be downloaded, the Mixer reports it and continues without it. All packets are loaded in memory, so large captures need time and RAM.

## Output

The results are in `output/`, and each run replaces the previous ones:

| File | Content |
| --- | --- |
| `output.pcap` | The mixed trace, with packets in time order |
| `output.csv` | One label per line, without a header: line 1 is the label of packet 1, and so on |
| `trace_id.png` | A QR code with the SHA-256 hash of `output.pcap`, which identifies the trace |

A label contains the capture name and the first seven characters of its SHA-256 hash, such as `trojan.zusy/pmnlv-b4d36fb`. Background captures have labels such as `outlook-background-5733500`.

Timestamps are relative: the trace starts at time 0, not at the date of the original captures.

To read packets and labels together:

```python
from scapy.all import PcapReader

with PcapReader("output/output.pcap") as packets, open("output/output.csv") as labels:
    for packet, label in zip(packets, labels):
        print(label.strip(), packet.summary())
```

## Configuration file

`config.yaml` is the recipe for the trace. You can edit it, or share it so that others can create the same trace. This example starts a malware capture 10 seconds after a background capture and gives both the same addresses:

```yaml
output_pcap: output/output.pcap
output_label: output/output.csv
traces:
- name: outlook-background
  trace_sha256: 5733500642fd2ed97679f24daca6dde693da031b0e699314442573a605b7e087
  uri: https://raw.githubusercontent.com/netgroup/background-trace/main/traces/outlook-background.pcap
  start_at: 0
  meta:
    infected_ip_address: 192.168.1.52
    infected_mac_address: "00:50:56:8c:8a:4a"
    gateway_ip_address: 192.168.1.1
    gateway_mac_address: "00:50:56:8c:16:64"
  preprocess: &same_network
    change_ip:
      infected_ip_address: 10.0.0.5
      gateway_ip_address: 10.0.0.1
    change_mac:
      infected_mac_address: "02:00:00:00:00:05"
      gateway_mac_address: "02:00:00:00:00:01"
- name: trojan.zusy/pmnlv
  trace_sha256: b4d36fbfbac1e3172dbd831ef88525a1c5db84dbb1fb492623575bb16782b419
  uri: https://raw.githubusercontent.com/netgroup/virussign-traces/main/traces/virussign.com_037ee64116d8244e4b7399e5f5fe8b8b.pcap
  start_at: 10
  meta:
    infected_ip_address: 192.168.1.59
    infected_mac_address: "00:50:56:8c:6e:c0"
    gateway_ip_address: 192.168.1.1
    gateway_mac_address: "00:50:56:8c:16:64"
  preprocess: *same_network
```

| Field | Meaning |
| --- | --- |
| `uri` | URL or local path of the capture |
| `trace_sha256` | SHA-256 hash of the capture. The Mixer warns you if the file does not match |
| `start_at` | Start time in the mixed trace, in seconds |
| `meta` | Original addresses of the infected machine and the gateway |
| `preprocess` | New addresses. Use `{}` to keep the original ones |

Write MAC addresses in quotes, because YAML can read some of them as numbers. The Mixer changes addresses in the Ethernet and IP headers only, not inside application data.

## Add your own traces

To mix one local capture, add it to `config.yaml` with its path in `uri`.

To add a whole dataset, publish a YAML file that describes its captures and add the URL of that file to `repositories.txt`, one URL per line. Lines that start with `#` are ignored. By default, the file lists the [MANTIS datasets](https://github.com/netgroup/mantis-framework#datasets).

```yaml
title: My dataset
traces:
- trace_name: my-capture
  trace_uri: traces/my-capture.pcap   # full URL, or path relative to this file
  trace_sha256: <SHA-256 of the PCAP file>
  first_packet_ts: 1718874586.282093
  last_packet_ts: 1718874649.760171
  infected_ip_address: 192.168.1.52
  infected_mac_address: "00:50:56:8c:8a:4a"
  gateway_ip_address: 192.168.1.1
  gateway_mac_address: "00:50:56:8c:16:64"
```

To collect new malware traffic, see [Create a new dataset](https://github.com/netgroup/mantis-framework#create-a-new-dataset).

## Paper and citation

MANTIS is described in a manuscript whose link will be added when a public version is available. To cite it, use the [BibTeX entry in the main repository](https://github.com/netgroup/mantis-framework#paper-and-citation).

## Contributors

MANTIS is developed at the CNIT NAM Lab and the University of Rome Tor Vergata.

- Lorenzo Bracciale ([@lorenzobracciale](https://github.com/lorenzobracciale))
- Giulio Sidoretti ([@giulio-sido](https://github.com/giulio-sido))
- Marco Calavaro ([@IlConteCvma](https://github.com/IlConteCvma))
- Eugenio Di Gaetano ([@EugenioDiGaetano](https://github.com/EugenioDiGaetano))
- Andrea Mayer ([@skorpion17](https://github.com/skorpion17))
- Stefano Salsano ([@StefanoSalsano](https://github.com/StefanoSalsano))
- Giuseppe Bianchi
- Pierpaolo Loreti ([@pierpaolo-loreti](https://github.com/pierpaolo-loreti))

Thanks also to [@Hastatus12](https://github.com/Hastatus12) for their code contributions.

## License

The MANTIS Mixer is released under the [MIT License](LICENSE).
