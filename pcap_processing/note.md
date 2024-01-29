# Parser

- extract csv from pcap with tshark
- read csv into dataframe
- generate labels
- read pcap file with scapy
- use labels to append all malware packets to new scapy packet list
- write to new pcap file

tshark command:
```
tshark -r capture.pcap -T fields -E header=y -E separator=, -E quote=d -E occurrence=f -e frame.time_utc -e eth.src -e eth.dst -e eth.type -e ip.src -e ip.dst -e ip.proto -e ipv6.src -e ipv6.dst -e ipv6.nxt -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport -e dns.qry.name -e dns.qry.type -e icmp.type > capture.csv
```



At each row of the logs do:
- Read syscall
- Advance trace to timestamp
- if reached end of trace exit
- enter switch depending on syscall
#### TODO change
sometimes packets and syscalls do not follow the same order and are mixed, so the trace needs to go back sometimes. Solution is to either clear the packet that has already been processed or to keep another dictionary that says if the packet has been processed or not.

## GetAddrInfoW
- decide if there is packet to search
- advance until you find DNS packets
- see packets 74-81: there are 4 requests and 4 replies, but only 2 syscalls. A WSA send and recv between them... ?
    - the 4 requests are ipv4 + ipv6 of type A and AAAA (A wants ipv4 while AAAA wants ipv6 ?)
    - the first 2 WSA send/recv are relative to HTTP traffic (port 80)
    - HTTP reply is 301 and tells client to do HTTPS
    - then the HTTPS traffic begins after the last DNS packet (port 443)

## IcmpSendEcho2Ex
- check that proto in logs is 1 (ICMP)
- check that packet has IP layer
- check that proto in IP layer is 1
- check that ICMP type corresponds to request/reply?
- check if address is same (dst for request, src for reply)
- keep advancing until you find packet
- advance 1 more and return cur pkt

## Icmp6SendEcho
- same as above, but with IPv6
- TODO generate some data just to check the code

## send / WSASend (recv / WSARecv)
TCP control messages (SYN, ACK...) are not reported as send calls. As for the recv calls, sometimes they are more than the number of packets
### questions
- is there a difference with WSA?
- how are the timestamps written on the logs file? There must be a bug if the recv is supposed to be same as send, check log lines 11-16 for an example (maybe best to just leave the real timestamp every time)
- is it possible that WSARecv packets are arriving before WSASend ones in log lines from 32? (but is this really a problem? maybe not)
### processing
- check logs file proto if TCP or UDP (6 / 17)
- check that packet has eth layer
- check ethertype (to know if IPv4 or IPv6)
- check that packet has IP layer
- check proto and confront with logs (TCP or UDP)
- check src/dst addr and port between pkt and log
- keep advancing until you find packet
- keep advancing until you don't find it anymore (because there can be more than 1)
- do more tests with UDP (is it just 1 packet for every log line in this case?) *UPDATE* it is just one packet, but packets received don't get logged using ncat 
- should account for eventual other packets present in the trace that should be just skipped while continuing the labeling of those of a certain TCP communication (at what point do I stop, how?)

## bind
this has to be used to identify TCP control traffic. I.e: pkts 214-224. Here the connection is never initiated and we can only see SYN and RST-ACK

## notes
when infecting powershell, the debug messages can break the executed programs (i.e. try to start a ncat server to listen to external connections)