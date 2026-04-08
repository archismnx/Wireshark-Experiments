from scapy.all import *
from collections import defaultdict

packets = rdpcap("packet_capture.pcapng")

conversations = defaultdict(list)

for pkt in packets:
    if IP in pkt:
        pair = (pkt[IP].src, pkt[IP].dst)
        conversations[pair].append(pkt)

max_pair = max(conversations, key=lambda x: sum(len(p) for p in conversations[x]))
print("Max data pair:", max_pair)

for pair, pkts in conversations.items():
    times = [p.time for p in pkts]
    avg_time = sum(times[i+1] - times[i] for i in range(len(times)-1)) / max(1, len(times)-1)
    print(pair, "Avg Inter Packet Time:", avg_time)
    print("Total Packets:", len(pkts))