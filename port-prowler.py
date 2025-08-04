import socket 
import argparse
from scapy.all import IP, TCP, sr1
import time

def TCPScan(ports, host):
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock: # Open a new socket 
                # Connect and if successful, close the connection
                sock.connect((host, port))
                print("Port " + str(port) + " seems to be open") 
                sock.close()
        except Exception as e:
            print("Port " + str(port) + " seems to be closed. Exception:", e) 
        port += 1

def UDPScan(ports, host):  
    configuredTimeout = 0.01
    for port in ports:  
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) # Open a new UDP socket     
            sock.sendto(bytes("Hello World!", "utf-8"), (host, port)) # Send the packet
            sock.settimeout(configuredTimeout) # Configure the socket to have a maximun timeout 
            received = sock.recv(1024)  # Then if we receive something, we know the port is opened 
            print("Port " + str(port) + " seems to be opened", received) 
        except socket.timeout as e: 
            print("Port " + str(port) + " seems to be closed") # The port is closed! 
        except Exception as e: 
            print(e) 
        finally:
            sock.close() 
        port += 1

def SYNscan(ports, host):
    for port in ports:
        pkt = IP(dst=host)/TCP(sport=20, dport=port, flags="S") # Create a raw packet with the [SYN] flag
        response = sr1(pkt, timeout=2, verbose=0)
        
        if response is None: # The server did not respond
            print(f"Port {port} - Filtered or no response")
        elif response.haslayer(TCP): # The server sent back a [SYN, ACK] response
            tcp_layer = response.getlayer(TCP)
            if tcp_layer.flags & 0x12 == 0x12:
                print(f"Port {port} - Open")
                # Send a [RST] packet to the server to stealthily close the connection
                rst_pkt = IP(dst=host)/TCP(dport=port, sport=pkt[TCP].sport,
                                           flags="R", seq=tcp_layer.ack, ack=tcp_layer.seq + 1)
                sr1(rst_pkt, timeout=1, verbose=0)
            elif tcp_layer.flags & 0x14 == 0x14:
                print(f"Port {port} - Closed")
        elif response.haslayer(ICMP): # The server sent an error message or operational information
            print(f"Port {port} - ICMP response received (likely filtered)")

def parsePortArg(portArg):
    if ',' in portArg: # Multiple ports
        portStringArray = portArg.split(',')
        portIntArray = []
        for portString in portStringArray:
            portIntArray.append(int(portString))
        return portIntArray
    elif '-' in portArg: # Range of ports
        portStringArray = portArg.split('-')
        portIntArray = []
        portRange = range(int(portStringArray[0]), int(portStringArray[1])+1)
        for port in portRange:
            portIntArray.append(port)
        return portIntArray
    else: # Single port
        return [int(portArg)]

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
                    prog='python3 port-prowler.py',
                    description='Nmap-like port scanner',
                    epilog='Text at the bottom of help')
    parser.add_argument("ip", metavar="<ip>")
    parser.add_argument("-p", "--port", help="Specify ports (single, multiple comma-separated, or range)")
    parser.add_argument("-tcp", help="Perform TCP scan", action="store_true")
    parser.add_argument("-udp", help="Perform UDP scan", action="store_true")
    parser.add_argument("-s", "-syn", help="TODO: Perform stealth scan", action="store_true")
    parser.add_argument("-f", help="TODO: Save output to file (provide filename after flag)")
    args = parser.parse_args()
    print(args.port, args.ip)

    if args.ip:
        if args.tcp:
            TCPScan(parsePortArg(args.port), args.ip)
        if args.udp:
            UDPScan(parsePortArg(args.port), args.ip)
        if args.s:       
            SYNscan(parsePortArg(args.port), args.ip)