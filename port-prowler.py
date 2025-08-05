import socket 
import argparse
import csv
import os
from scapy.all import IP, TCP, sr1

def TCPScan(ports, host):
    portDict = {}
    for port in ports:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock: # Open a new socket 
                # Connect and if successful, close the connection
                sock.connect((host, port))
                print(f"Port {port} - Open")
                portDict[port] = "Open"
                sock.close()
        except Exception as e:
            print(f"Port {port} - Closed")
            portDict[port] = "Closed"
    return portDict

def UDPScan(ports, host):  
    portDict = {}
    configuredTimeout = 0.01
    for port in ports:  
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) # Open a new UDP socket     
            sock.sendto(bytes("Hello World!", "utf-8"), (host, port)) # Send the packet
            sock.settimeout(configuredTimeout) # Configure the socket to have a maximun timeout 
            _ = sock.recv(1024)  # Then if we receive something, we know the port is opened 
            print(f"Port {port} - Open")
            portDict[port] = "Open"
        except socket.timeout as e: 
            print(f"Port {port} - Closed") # The port is closed! 
            portDict[port] = "Closed"
        except Exception as e: 
            print(e) 
        finally:
            sock.close() 
    return portDict
    

def SYNscan(ports, host):
    portDict = {}
    for port in ports:
        pkt = IP(dst=host)/TCP(sport=20, dport=port, flags="S") # Create a raw packet with the [SYN] flag
        response = sr1(pkt, timeout=2, verbose=0)
        
        if response is None: # The server did not respond
            print(f"Port {port} - Filtered or no response")
            portDict[port] = "Filtered or no response"
        elif response.haslayer(TCP): # The server sent back a [SYN, ACK] response
            tcp_layer = response.getlayer(TCP)
            if tcp_layer.flags & 0x12 == 0x12:
                print(f"Port {port} - Open")
                portDict[port] = "Open"
                # Send a [RST] packet to the server to stealthily close the connection
                rst_pkt = IP(dst=host)/TCP(dport=port, sport=pkt[TCP].sport,
                                           flags="R", seq=tcp_layer.ack, ack=tcp_layer.seq + 1)
                sr1(rst_pkt, timeout=1, verbose=0)
            elif tcp_layer.flags & 0x14 == 0x14:
                print(f"Port {port} - Closed")
                portDict[port] = "Closed"
        elif response.haslayer(ICMP): # The server sent an error message or operational information
            print(f"Port {port} - ICMP response received (likely filtered)")
            portDict[port] = "ICMP response received (likely filtered)"
    return portDict
    

def parsePortArg(portArg):
    portArray = []
    if ',' in portArg: # Multiple ports
        portStringArray = portArg.split(',')
        for portString in portStringArray:
            portArray.append(int(portString))
    elif '-' in portArg: # Range of ports
        portStringArray = portArg.split('-')
        portRange = range(int(portStringArray[0]), int(portStringArray[1])+1)
        for port in portRange:
            portArray.append(port)
    elif len(portArg) > 0: # Single port
        portArray.append(int(portArg)) 
    else: # Top 1000 most used ports (default)
        csvFileContents = []
        with open("top-1000-ports.csv", newline='') as csvfile:
            portReader = csv.reader(csvfile, delimiter=' ', quotechar='|')
            for row in portReader:
                csvFileContents = row
            csvfile.close()
        for portString in csvFileContents[0].split(","):
            portArray.append(int(portString))
    return portArray
    
def createOutputFolder():
    try:
        os.mkdir("output")
    except OSError:
        return

def writeOutputToFile(fileName, portDict):
    createOutputFolder() # Create folder for file outputs
    # Create filePath
    filePath = "./output/"
    if '.' not in fileName:
        fileName += ".txt"
    filePath += fileName
    
    with open(filePath, "w") as f: # Write contents into file
        text = ""
        for port in portDict:
            text += f"{port}: {portDict[port]}\n"
        f.write(text)
        f.close()

if __name__ == "__main__":
    # Argument parser
    parser = argparse.ArgumentParser(
                    prog='python3 port-prowler.py',
                    description='Nmap-like port scanner',
                    epilog='-ˋˏ ༻❁✿❀༺ ˎˊ-')
    parser.add_argument("ip", help="The IP address you want to scan", metavar="<ip>")
    parser.add_argument("-p", "--port", help="Specify ports (single, multiple comma-separated, or range)", default=[])
    parser.add_argument("-tcp", help="Perform TCP scan", action="store_true")
    parser.add_argument("-udp", help="Perform UDP scan", action="store_true")
    parser.add_argument("-s", "-syn", help="Perform stealth scan", action="store_true")
    parser.add_argument("-f", "--file", help="Save output to file (provide filename after flag)")
    args = parser.parse_args()

    portDict = {} # The dict containing ports for file output
    if args.ip:
        if args.tcp:
            print(f"Scanning {args.ip}...")
            portDict = TCPScan(parsePortArg(args.port), args.ip)
        if args.udp:
            print(f"Scanning {args.ip}...")
            portDict = UDPScan(parsePortArg(args.port), args.ip)
        if args.s or (args.tcp == False and args.udp == False): # If no option is selected, do a SYN scan (default)
            print(f"Scanning (stealth) {args.ip}...")
            portDict = SYNscan(parsePortArg(args.port), args.ip)
        if args.f:
            writeOutputToFile(args.f, portDict)
