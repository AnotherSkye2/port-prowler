import socket 

if __name__ == "__main__":
    port = 0; 
    upperLimit = 8002; 
    host = "172.31.6.154"; 
    while (port < upperLimit):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.connect((host, port))
                print("Port " + str(port) + " seems to be open"); 
                s.close()
        except Exception as e:
            print("Port " + str(port) + " seems to be closed. Exception:", e); 
        port += 1
    