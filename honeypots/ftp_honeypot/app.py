import socket
import threading

def handle_client(client_socket, address):
    print(f"FTP Honeypot: Connection from {address}")
    client_socket.send(b"220 FTP Honeypot Ready\r\n")
    client_socket.close()

def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", 21))
    server.listen(5)
    print("FTP Honeypot listening on port 21...")
    while True:
        client_socket, addr = server.accept()
        threading.Thread(target=handle_client, args=(client_socket, addr)).start()

if __name__ == '__main__':
    start_server()