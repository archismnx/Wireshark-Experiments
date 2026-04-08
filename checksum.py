from scapy.all import* 
p=rdpcap("capture.pcap") 
for i,x in enumerate(p): 
 print("\nPacket:",i+1) 
 if IP in x:print("IP:",x[IP].chksum) 
 if TCP in x:print("TCP:",x[TCP].chksum) 
 if UDP in x:print("UDP:",x[UDP].chksum) 
 if ICMP in x:print("ICMP:",x[ICMP].chksum) 