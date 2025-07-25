import socket 
import argparse

def TCPScan():
    port = 0
    upperLimit = 8002
    host = "172.31.6.154"
    while (port < upperLimit):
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

def UDPScan():  
    port = 1 
    upperLimit = 14
    host = "172.31.6.154"
    configuredTimeout = 1
    
    while (port < upperLimit):  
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
            # TODO Auto-generated except: block 
            print(e) 
        finally:
            sock.close() 
        port += 1



if __name__ == "__main__":
    # TCPScan()
    # UDPScan()
    parser = argparse.ArgumentParser(
                    prog='python3 port-prowler.py',
                    description='What the program does',
                    epilog='Text at the bottom of help')
    parser.add_argument("-p", "--port", help="Specify ports (single, multiple comma-separated, or range)",)
    parser.add_argument("-tcp", help="Perform TCP scan",)
    parser.add_argument("-udp", help="Perform UDP scan",)
    parser.add_argument("-s", help="TODO: Perform stealth scan",)
    parser.add_argument("-f", help="TODO: Save output to file (provide filename after flag)",)
    args = parser.parse_args()
    print(args)
