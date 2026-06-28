# 🔍 Basic Network Sniffer

A Python-based network packet sniffer built with Scapy.
Developed as part of the CodeAlpha Cybersecurity Internship.

## 💡 Features
- Captures live network packets in real time
- Displays: Source IP, Destination IP, Protocol, Port, Payload
- Filter by protocol: TCP, UDP, ICMP
- Save captured packets to log.txt

## 🛠️ Requirements
- Python 3.7+
- Npcap (Windows) — https://npcap.com
- Scapy library

## ⚙️ Installation
pip install -r requirements.txt

## 🚀 Usage
python sniffer.py                  -> capture all traffic
python sniffer.py --filter tcp     -> TCP only
python sniffer.py --filter udp     -> UDP only
python sniffer.py --filter icmp    -> ICMP only
python sniffer.py --count 100      -> capture 100 packets
python sniffer.py --log            -> save output to log.txt

## ⚠️ Important
Must be run as Administrator (Windows) or sudo (Linux/Mac)
Raw packet capture requires elevated privileges.

## 🧰 Tools Used
- Python 3
- Scapy
- Npcap (Windows packet capture driver)

## 👩‍💻 Author
Armeen — CodeAlpha Cybersecurity Internship