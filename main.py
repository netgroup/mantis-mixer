from scapy.all import *
packets = rdpcap("pcaps/capture.pcap")
packets.summary()  


# read configuration from file
# read traces from the sources
# compose the trace
# apply filter (e.g., change IP/MAC addresses according to a topology)
# print a summary (can we produce a unique ID for a mixture?)
