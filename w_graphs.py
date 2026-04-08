from scapy.all import *
import matplotlib.pyplot as plt
from collections import defaultdict
import math

packets = rdpcap("packet_capture.pcapng")

BIN_SIZE = 1 

start_time = packets[0].time

total = defaultdict(int)
tcp = defaultdict(int)
udp = defaultdict(int)
dns = defaultdict(int)
icmp = defaultdict(int)

for pkt in packets:
    t = pkt.time - start_time
    bin_index = int(t // BIN_SIZE)

    total[bin_index] += 1
    if pkt.haslayer(TCP):
        tcp[bin_index] += 1
    if pkt.haslayer(UDP):
        udp[bin_index] += 1
    if pkt.haslayer(DNS):
        dns[bin_index] += 1
    if pkt.haslayer(ICMP):
        icmp[bin_index] += 1

bins = sorted(total.keys())
time_axis = [b * BIN_SIZE for b in bins]

def save_graph(data, title, filename):
    values = [data[b] for b in bins]
    plt.figure()
    plt.plot(time_axis, values, marker='o')
    plt.xlabel("Time (seconds)")
    plt.ylabel("Packets per second")
    plt.title(title)
    plt.grid(True)
    plt.savefig(filename)
    plt.close()

save_graph(total, "Total Packets per Second", "graph_total_packets.png")
save_graph(tcp, "TCP Packets per Second", "graph_tcp_packets.png")
save_graph(udp, "UDP Packets per Second", "graph_udp_packets.png")
save_graph(dns, "DNS Packets per Second", "graph_dns_packets.png")
save_graph(icmp, "ICMP Packets per Second", "graph_icmp_packets.png")

print("Correct IO graphs generated and saved successfully.")
