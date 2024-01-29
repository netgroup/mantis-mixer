
MARGIN = 0.01 # seconds
ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86dd

# advance trace to the first packet after the timestamp
# return the index of the packet
def advance_trace_ts(trace, timestamp, cur_pkt):
    # always advance at least one packet
    # if cur_pkt < len(trace) - 1:
    #     cur_pkt += 1
    # else:
    #     return -1
    for i in range(cur_pkt, len(trace)):
        if trace['frame.time_utc'][i] >= timestamp - MARGIN:
            return i
    return -1

# find ICMP packet
def find_icmp(trace, cur_pkt, addr, direction, proto):
# TODO add IPv6
    if proto == 1:
        for i in range(cur_pkt, len(trace)):
            if trace["ip.src"][i] != trace["ip.src"][i]:
                print("no IP layer present")
                continue
            if trace["ip.proto"][i] != 1:
                print("no ICMP")
                continue
            # print(f"addr: {addr}")
            # print(f" src: {ip_layer.src}, dst: {ip_layer.dst}")
            if direction == "request":
                if addr == trace["ip.dst"][i]:
                    # print(f"found:\n{trace[i]}")
                    # advance 1 pkt
                    i += 1
                    break
            elif direction == "reply":
                if addr == trace["ip.src"][i]:
                    # print(f"found:\n{trace[i]}")
                    # advance 1 pkt
                    i += 1
                    break
            else:
                print("unknown ICMP direction")
                return -1
        return i
    else:
        print("not implemented")
        return -1
    

# find send/recv packets
def find_send_recv(trace, cur_pkt, direction, src_addr, dst_addr, proto, src_port, dst_port):
    for i in range(cur_pkt, len(trace)):
        print(i)
        # check ethertype (for IP or IPv6) and get layer 3
        if trace["eth.src"][i] != trace["eth.src"][i]:
            print("no ETH layer")
            continue
        print(f"ethertype: {trace['eth.type'][i]}")
        if trace['eth.type'][i] == str(ETH_P_IP):
            ip = "ip"
        elif trace['eth.type'][i] == str(ETH_P_IPV6):
            ip = "ipv6"
        else:
            print(f"ethertype not implemented: {trace['eth.type'][i]}")
            return -1
        # check proto (TCP or UDP) and get layer 4
        if proto == 6:
            print("TCP")
            l4 = "tcp"
        elif proto == 17:
            print("UDP")
            l4 = "udp"
        else:
            print(f"proto non implemented: {proto}")
            return -1
        if trace[f"{ip}.src"][i] != trace[f"{ip}.src"][i]:
            print("no IP layer present")
            continue
        if trace[f"{l4}.srcport"][i] != trace[f"{l4}.srcport"][i]:
            print("no transport layer")
            continue
        print(f"src addr: {src_addr}, dst addr: {dst_addr}")
        print(f"src port: {src_port}, dst port: {dst_port}")
        print(f"pkt src: {trace[f'{ip}.src'][i]}-{trace[f'{l4}.srcport'][i]}, dst: {trace[f'{ip}.dst'][i]}-{trace[f'{l4}.dstport'][i]}")
        # advance 1 pkt
        i += 1
        break
    return i