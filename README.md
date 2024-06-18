# Mescal - Malware Trace Cretor 
This program will create a labelled dataset mixing different labelled network traces.

## Install

Python 3.5 or higher

```shell
$ pip install -r requirements.txt
```

## Usage

```shell
$ python main.py conf.yaml
```

Where 'conf.yaml' is a configuration file contianing the details of the traces to be mixed.
Input data can be placed in the `data` folder. 
Output data will be generated according to the configuration setup.

## Configure
The configuration is passed through three main section in the YAML configuration file.

The first is the name of the 


```yaml
traces:
  - name: sample_trace # for CSV label
    capture: "capture1.pcap" # file:// or https://
    metadata: "capture1_meta.json" # info IP, network, GW, MAC
    start_at: 600 # initial time offset
    preprocess: 
      - put_my_ip
      - put_my_mac
```

Download malware from here
https://vx-underground.org/Samples