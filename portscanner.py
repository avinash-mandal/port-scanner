"""
=========================================================
Project Title : TCP Port Scanner
Author        : avinash mandal
Internship    : Cyber Security / Python Internship
Language      : Python 3.x

Description:
------------
This program scans a specified range of TCP ports on a
target host to determine which ports are open.

Features:
---------
1. Accepts hostname or IP address.
2. Scans a user-defined range of ports.
3. Displays open ports.
4. Calculates total scan time.
5. Uses multithreading for faster scanning.
6. Handles invalid inputs and connection errors.

Note:
-----
Use this program only on systems that you own or have
explicit permission to scan.
=========================================================
"""

import socket
import threading
import time
from queue import Queue


# -------------------------------------------------------
# Configuration
# -------------------------------------------------------

THREADS = 100              # Number of worker threads
TIMEOUT = 0.5              # Socket timeout in seconds

# Queue to store ports waiting to be scanned
port_queue = Queue()

# List to store open ports
open_ports = []

# Lock for thread-safe operations
lock = threading.Lock()


# -------------------------------------------------------
# Function: Scan a single TCP port
# -------------------------------------------------------

def scan_port(host, port):
    """
    Attempts to connect to a TCP port.

    Parameters:
        host (str): Target IP address
        port (int): Port number

    Returns:
        None
    """

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(TIMEOUT)

        result = sock.connect_ex((host, port))

        if result == 0:
            with lock:
                open_ports.append(port)
                print(f"[OPEN ] Port {port}")

        sock.close()

    except socket.error:
        pass


# -------------------------------------------------------
# Worker Thread
# -------------------------------------------------------

def worker(host):
    """
    Worker thread continuously scans ports from queue.
    """

    while True:
        port = port_queue.get()

        scan_port(host, port)

        port_queue.task_done()


# -------------------------------------------------------
# Main Scanner Function
# -------------------------------------------------------

def start_scan(host, start_port, end_port):
    """
    Starts multithreaded port scanning.
    """

    print("\n===================================")
    print("      TCP PORT SCANNER")
    print("===================================")
    print(f"Target      : {host}")
    print(f"Port Range  : {start_port} - {end_port}")
    print("Scanning...\n")

    start_time = time.time()

    # Create worker threads
    for _ in range(THREADS):
        thread = threading.Thread(target=worker, args=(host,))
        thread.daemon = True
        thread.start()

    # Add ports to queue
    for port in range(start_port, end_port + 1):
        port_queue.put(port)

    # Wait until all ports are scanned
    port_queue.join()

    end_time = time.time()

    print("\n===================================")
    print("Scan Completed")
    print("===================================")

    if open_ports:
        print("Open Ports:")
        for port in sorted(open_ports):
            print(f"  - {port}")
    else:
        print("No open ports found.")

    print(f"\nTotal Open Ports : {len(open_ports)}")
    print(f"Scan Time        : {end_time - start_time:.2f} seconds")


# -------------------------------------------------------
# Main Program
# -------------------------------------------------------

def main():
    """
    Program entry point.
    """

    print("TCP Port Scanner")
    print("----------------")

    target = input("Enter Hostname or IP Address: ")

    try:
        target_ip = socket.gethostbyname(target)
    except socket.gaierror:
        print("\nError: Invalid hostname.")
        return

    try:
        start_port = int(input("Start Port : "))
        end_port = int(input("End Port   : "))

        if start_port < 1 or end_port > 65535:
            print("Ports must be between 1 and 65535.")
            return

        if start_port > end_port:
            print("Start port cannot be greater than end port.")
            return

    except ValueError:
        print("Please enter valid port numbers.")
        return

    start_scan(target_ip, start_port, end_port)


# -------------------------------------------------------
# Execute Program
# -------------------------------------------------------

if __name__ == "__main__":
    main()