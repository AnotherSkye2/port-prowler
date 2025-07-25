import socket 
import argparse

def TCPScan(ports, host):
    for port in ports:
        try:

            # We open a new socket 
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s: # TCP

                # We connect and if successful, close the connection
                s.connect((host, port))
                print("Port " + str(port) + " seems to be open") 
                s.close()

        except Exception as e:
            print("Port " + str(port) + " seems to be closed. Exception:", e) 
        port += 1

def UDPScan(ports, host):  
    configuredTimeout = 0.01
    for port in ports:  
        try:
            # We open a new UDP socket 
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM) # UDP            
        
            # We send the packet
            sock.sendto(bytes("Hello World!", "utf-8"), (host, port))
        
            # We configure the socket to have a maximun timeout 
            sock.settimeout(configuredTimeout) 
        
            # Then if we receive something, we know the port is opened 
            received = sock.recv(1024)
            print("Port " + str(port) + " seems to be opened", received) 
        
        except socket.timeout as e: 
            # The port is closed! 
            print("Port " + str(port) + " seems to be closed") 
        except Exception as e: 
            print(e) 
        finally:
            sock.close() 
        port += 1

def parsePortArg(portArg):
    # Multiple ports
    if ',' in portArg:
        portStringArray = portArg.split(',')
        portIntArray = []
        for portString in portStringArray:
            portIntArray.append(int(portString))
        return portIntArray
    # Range of ports
    elif '-' in portArg:
        portStringArray = portArg.split('-')
        portIntArray = []
        portRange = range(int(portStringArray[0]), int(portStringArray[1]))
        for port in portRange:
            portIntArray.append(port)
        return portIntArray
    # Single port
    else:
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
    parser.add_argument("-s", help="TODO: Perform stealth scan", action="store_true")
    parser.add_argument("-f", help="TODO: Save output to file (provide filename after flag)")
    args = parser.parse_args()
    print(args.port, args.ip)
    if args.ip:
        if args.tcp:
            TCPScan(parsePortArg(args.port), args.ip)
        if args.udp:
            UDPScan(parsePortArg(args.port), args.ip)

    