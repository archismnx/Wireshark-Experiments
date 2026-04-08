from scapy.all import *

packets = rdpcap("packet_capture.pcapng")

total_packets = len(packets)
total_size = sum(len(pkt) for pkt in packets)
header_size = total_size - sum(len(pkt.payload) for pkt in packets)

print("Total Packets:", total_packets)
print("Total Data Size:", total_size, "bytes")
print("Header Size:", header_size, "bytes")
