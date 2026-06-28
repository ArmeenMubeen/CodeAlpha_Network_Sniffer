from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
import argparse
import datetime

# ── Argument Parser ──────────────────────────────────────────────────
# This lets user pass options like --filter tcp or --count 100
parser = argparse.ArgumentParser(description="Basic Network Sniffer")
parser.add_argument("--filter", type=str, default="",
                    help="Filter: tcp | udp | icmp | blank = all")
parser.add_argument("--count", type=int, default=50,
                    help="Number of packets to capture (default: 50)")
parser.add_argument("--log", action="store_true",
                    help="Save output to log.txt")
args = parser.parse_args()

# ── Log File Setup ────────────────────────────────────────────────────
# If user passed --log, open a file to save output
log_file = None
if args.log:
    log_file = open("log.txt", "w")
    print("📄 Logging enabled — output will be saved to log.txt\n")

# ── Output Helper ─────────────────────────────────────────────────────
# This function prints to terminal AND writes to log if enabled
def output(text):
    print(text)
    if log_file:
        log_file.write(text + "\n")

# ── Packet Handler ────────────────────────────────────────────────────
# This function runs automatically for every packet captured
def packet_callback(packet):
    if IP in packet:  # Only process packets that have an IP layer
        src_ip    = packet[IP].src        # Where packet came from
        dst_ip    = packet[IP].dst        # Where packet is going
        timestamp = datetime.datetime.now().strftime("%H:%M:%S")

        # Identify which protocol this packet uses
        if TCP in packet:
            proto = "TCP"
            port  = f"Port {packet[TCP].sport} -> {packet[TCP].dport}"
        elif UDP in packet:
            proto = "UDP"
            port  = f"Port {packet[UDP].sport} -> {packet[UDP].dport}"
        elif ICMP in packet:
            proto = "ICMP"
            port  = "N/A"
        else:
            proto = "OTHER"
            port  = "N/A"

        # Extract raw payload data if present (first 80 chars only)
        payload = ""
        if Raw in packet:
            payload = str(packet[Raw].load)[:80]

        # Print packet info
        output(f"[{timestamp}] [{proto}]  {src_ip} -> {dst_ip}   {port}")
        if payload:
            output(f"Payload: {payload}")
        output("-" * 70)

# ── Start Sniffing ────────────────────────────────────────────────────
# Map user's filter word to BPF (Berkeley Packet Filter) syntax
filter_map = {"tcp": "tcp", "udp": "udp", "icmp": "icmp"}
bpf = filter_map.get(args.filter.lower(), "")

print(f"🔍 Sniffing {'[' + args.filter.upper() + ']' if bpf else '[ALL TRAFFIC]'}"
      f" — capturing {args.count} packets...")
print("   Press Ctrl+C to stop early.\n")

try:
    sniff(prn=packet_callback,   # call this function per packet
          count=args.count,       # stop after this many packets
          store=False,            # don't store in RAM
          filter=bpf)             # apply protocol filter
except KeyboardInterrupt:
    print("\n⛔ Stopped manually.")
finally:
    if log_file:
        log_file.close()
        print("✅ Log saved to log.txt")