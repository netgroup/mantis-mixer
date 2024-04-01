from scapy.all import *
import pandas as pd
import argparse

#TODO controlla pacc 496 e seccessivi, sono nel log ma non dovrebbero

TRACE = "ping_wget_udp_v2.pcap"
LOGS = "ping_wget_udp_logs_v2.txt"
OUT_FILE = "out.pcap"

MARGIN = 1 # [s]
LDAP_DELTA = 116444736000000000 # [100 ns]

ETH_P_IP = 0x0800
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_ICMP = 1
ECHO_REQ = 8
ECHO_REP = 0

OUT = "OUT"
IN = "IN"

tcp_conn_list = list()
pkt_list_out = list()

COLUMNS = ["tstamp",
           "direction",
           "pid",
           "tid",
           "eth.src",
           "eth.dst",
           "eth.type",
           "ip.src",
           "ip.dst",
           "ip.proto",
           "srcport",
           "dstport"]


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument("-t", metavar="trace_file_path", default=TRACE, help="path to trace file")
    parser.add_argument("-l", metavar="logs_file_path", default=LOGS, help="path to logs file")
    parser.add_argument("-o", metavar="out_file_path", default=OUT_FILE, help="path to out file")
    args = parser.parse_args()
    return args.l, args.t, args.o


def read_logs(log_file):
    logs = pd.read_csv(log_file, header=None, names=COLUMNS)
    # remove the delta and convert from 100 ns to seconds (1e7)
    logs["tstamp"] = logs["tstamp"].apply(lambda x: (x - LDAP_DELTA) / 1e7)
    # fix hex values
    logs["eth.type"] = logs["eth.type"].apply(lambda x: int(str(x), 16))
    logs.fillna("", inplace=True)
    return logs


def read_trace(trace_file):
    trace = rdpcap(trace_file)
    return trace


def trace_find_idx_from_ts(trace, timestamp, direction):
    # add margin to deal with desync
    if direction == OUT:
        # timestamp has to be greater
        for i in range(len(trace)):
            if trace[i].time >= timestamp - MARGIN:
                return i
    elif direction == IN:
        # timestamp has to be lower
        for i in range(len(trace)):
            if trace[i].time <= timestamp + MARGIN and trace[i+1].time > timestamp + MARGIN:
                return i
    # not found
    return -1


def check_pkt_eq_log(pkt, log, icmp_reply_seq=False):
    # TODO empty fields?
    # TODO all layers and protocols (IPv6?)
    if log["ip.proto"] == IPPROTO_UDP:
        if UDP in pkt:
            # print(pkt[UDP].sport)
            return (pkt[UDP].sport == log["srcport"] and
                    pkt[UDP].dport == log["dstport"] and
                    pkt[IP].src == log["ip.src"] and
                    pkt[IP].dst == log["ip.dst"] and
                    pkt[Ether].src == log["eth.src"] and
                    pkt[Ether].dst == log["eth.dst"])
        else:
            return False
    elif log["ip.proto"] == IPPROTO_TCP:
        if TCP in pkt:
            return (pkt[TCP].sport == log["srcport"] and
                    pkt[TCP].dport == log["dstport"] and
                    pkt[IP].src == log["ip.src"] and
                    pkt[IP].dst == log["ip.dst"] and
                    pkt[Ether].src == log["eth.src"] and
                    pkt[Ether].dst == log["eth.dst"])
        else:
            return False
    elif log["ip.proto"] == IPPROTO_ICMP:
        if ICMP in pkt:
            if not icmp_reply_seq:
                # print("icmp_req")
                return (pkt[ICMP].type == ECHO_REQ and
                        log["srcport"] == ECHO_REQ and
                        pkt[IP].src == log["ip.src"] and
                        pkt[IP].dst == log["ip.dst"] and
                        pkt[Ether].src == log["eth.src"] and
                        pkt[Ether].dst == log["eth.dst"])
            else:
                # print("icmp_rep")
                return (pkt[ICMP].type == ECHO_REP and
                        pkt[ICMP].seq == icmp_reply_seq and
                        pkt[IP].dst == log["ip.src"] and
                        pkt[IP].src == log["ip.dst"] and
                        pkt[Ether].src == log["eth.dst"] and
                        pkt[Ether].dst == log["eth.src"])
        else:
            return False
    else:
        # generic
        return (pkt[IP].src == log["ip.src"] and
                pkt[IP].dst == log["ip.dst"] and
                pkt[Ether].src == log["eth.src"] and
                pkt[Ether].dst == log["eth.dst"])
    

def find_pkt(log, trace):
    # get first packet in trace from timestamp
    start_idx = trace_find_idx_from_ts(trace, log["tstamp"], log["direction"])
    # if packet is incoming need to loop backwards
    if log["direction"] == OUT:
        rng = range(start_idx, len(trace))
    elif log["direction"] == IN:
        rng = range(start_idx, 0, -1)
    else:
        print(f"direction unknown: {log['direction']}")
        return -1
    # loop over trace
    for idx in rng:
        # print(f"pkt #{idx} - log time: {log['tstamp']}, pkt time: {trace[idx].time}")
        # end search if delay is greater than MARGIN (100 ms)
        if abs(trace[idx].time - log["tstamp"]) > MARGIN:
            print(f"[WARN] delay margin exceeded, log: {log['tstamp']}, cur pkt in trace: {trace[idx].time}")
            return -1
        if check_pkt_eq_log(trace[idx], log):
            return idx
    # end of trace reached
    return -1


def compare_tcp_conn(pkt, conn):
    # TODO ipv6
    if IP in pkt:
        sadd = pkt[IP].src
        dadd = pkt[IP].dst
    elif IP6 in pkt:
        return False
    else:
        return False
    if TCP in pkt:
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
    else:
        return False
    
    return (
        (sadd == conn["sock1"]["ip"] and
         sport == conn["sock1"]["port"] and
         dadd == conn["sock2"]["ip"] and
         dport == conn["sock2"]["port"])
        or
        (dadd == conn["sock1"]["ip"] and
         dport == conn["sock1"]["port"] and
         sadd == conn["sock2"]["ip"] and
         sport == conn["sock2"]["port"])
        )


def find_tcp(log, trace):
    '''
    just take everything from a TCP connection
    if something else reopens a connection using the same couple of ports
    there will be an error
    (should not look at MAC addresses?)

    POSSIBLE IMPROVEMENTS:
    - go over every single packet, then complete with missing ACKs
    - check that handshake was completed
    - check if connection is closed (FIN, RST)
    '''
    # first check conn
    conn = {
        "sock1": {"ip": log["ip.src"], "port": log["srcport"]},
        "sock2": {"ip": log["ip.dst"], "port": log["dstport"]}
    }
    conn_rev = {
        "sock1": conn["sock2"],
        "sock2": conn["sock1"]
    }
    # check if the connection has been already processed
    if conn in tcp_conn_list:
        return

    # find first packet
    first_pkt_idx = find_pkt(log, trace)
    if first_pkt_idx < 0:
        # not found
        return
    pkt_idx_list = list()
    for idx in range(first_pkt_idx, len(trace)):
        if compare_tcp_conn(trace[idx], conn):
            print(f"found: pkt #{idx}")
            pkt_idx_list.append(idx)
            # add to output list
            pkt_list_out.append(trace[idx])
    # start removing from the last one, to not break the index
    for idx in reversed(pkt_idx_list):
        print(f"elim #{idx}")
        trace.pop(idx)
    
    tcp_conn_list.append(conn)
    tcp_conn_list.append(conn_rev)


def find_udp(log, trace):
    idx = find_pkt(log, trace)
    if idx < 0:
        # not found
        return
    print(f"found, pkt #{idx}")
    # when found, remove from input trace and add to output trace
    pkt_list_out.append(trace.pop(idx))


def find_ip_generic(log, trace):
    idx = find_pkt(log, trace)
    if idx < 0:
        # not found
        return
    print(f"found, pkt #{idx}")
    # when found, remove from input trace and add to output trace
    pkt_list_out.append(trace.pop(idx))


def find_icmp(log, trace):
    '''
    only the outgoing echo request will be in the logs file
    the reply has to be found in the trace
    (other ICMP types are not considered for now)
    '''
    # echo request appears to have source port 8, like the type
    if log["srcport"] != ECHO_REQ:
        print(f"This packet does not seem like an echo request, other types are not implemented yet\n{log}")
        return
    echo_req_idx = find_pkt(log, trace)
    if echo_req_idx < 0:
        # not found
        return
    print(f"found, pkt #{echo_req_idx}")
    icmp_reply_seq = trace[echo_req_idx][ICMP].seq
    # when found, remove from input trace and add to output trace
    pkt_list_out.append(trace.pop(echo_req_idx))
    # find echo reply
    echo_rep_idx_list = list()
    for idx in range(echo_req_idx, len(trace)):
        if check_pkt_eq_log(trace[idx], log, icmp_reply_seq=icmp_reply_seq):
            print(f"reply found, pkt #{idx}")
            echo_rep_idx_list.append(idx)
            # add to output list
            pkt_list_out.append(trace[idx])

    if len(echo_rep_idx_list) == 0:
        print(f"no reply found for echo request")
        return
    # start removing from the last one, to not break the index
    for idx in reversed(echo_rep_idx_list):
        print(f"elim #{idx}")
        trace.pop(idx)


def parse_pcap(logs_file, trace_file, out_file):
    logs = read_logs(logs_file)
    trace = read_trace(trace_file)
    for _, log in logs.iterrows():
        if log["eth.type"] == ETH_P_IP:
            # print("IPv4 packet")
            if log["ip.proto"] == IPPROTO_TCP:
                print("TCP packet")
                find_tcp(log, trace)
            elif log["ip.proto"] == IPPROTO_UDP:
                print("UDP packet")
                find_udp(log, trace)
            elif log["ip.proto"] == IPPROTO_ICMP:
                print("ICMP packet")
                find_icmp(log, trace)
            else:
                print(f"generic packet: ip.proto = {log['ip.proto']}")
                find_ip_generic(log, trace)
        else:
            print(f"eth.type = {log['eth.type']}, not implemented yet!")
            # TODO IPv6, ARP?
            continue
    # sort pkt list by timestamp and make scapy pkt list
    trace_out = PacketList(sorted(pkt_list_out, key=lambda x: x.time))
    # write output pcap
    wrpcap(out_file, trace_out)


if __name__ == "__main__":
    logs_file, trace_file, out_file = parse_args()
    parse_pcap(logs_file, trace_file, out_file)