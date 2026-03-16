import socket
import threading
import argparse
import time

open_ports = []


def banner_grab(target, port):
    try:
        s = socket.socket()
        s.settimeout(1)
        s.connect((target, port))

        if port == 80 or port == 8080:
            s.send(b"HEAD / HTTP/1.0\r\n\r\n")

        banner = s.recv(1024).decode().strip()
        return banner

    except:
        return "No banner"

    finally:
        s.close()


def detect_service(port):
    try:
        return socket.getservbyport(port)
    except:
        return "unknown"


def vulnerability_check(port, service):

    if port == 21:
        return "FTP may allow anonymous login"

    if port == 22:
        return "Check SSH version for vulnerabilities"

    if port == 23:
        return "Telnet is insecure"

    if port == 53:
        return "Check for DNS zone transfer"

    if port == 80:
        return "Check HTTP headers and outdated server"

    return "No obvious issue"


def scan_port(target, port):

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)

        result = s.connect_ex((target, port))

        if result == 0:

            service = detect_service(port)
            banner = banner_grab(target, port)
            vuln = vulnerability_check(port, service)

            print(f"\n[OPEN] Port {port}")
            print(f"Service: {service}")
            print(f"Banner: {banner}")
            print(f"Security Note: {vuln}")

            open_ports.append(port)

        s.close()

    except:
        pass


def main():

    parser = argparse.ArgumentParser(description="Advanced Python Port Scanner")
    parser.add_argument("-t", "--target", required=True, help="Target IP")
    parser.add_argument("-p", "--ports", default="1-1024", help="Port range")

    args = parser.parse_args()

    target = args.target
    start_port, end_port = map(int, args.ports.split("-"))

    print("\n===== Advanced Port Scanner =====")
    print("Target:", target)
    print("Scan Mode: TCP Connect")
    print(f"Port Range: {start_port}-{end_port}")
    print("=================================\n")

    start_time = time.time()

    threads = []

    for port in range(start_port, end_port + 1):

        print(f"Scanning port {port}...", end="\r")

        thread = threading.Thread(target=scan_port, args=(target, port))
        thread.start()
        threads.append(thread)

    for thread in threads:
        thread.join()

    end_time = time.time()

    print("\n\nScan Complete")
    print("---------------------------")

    if open_ports:
        print("Open Ports:", open_ports)
    else:
        print("No open ports detected")

    print("Scan Time:", round(end_time - start_time, 2), "seconds")


if __name__ == "__main__":
    main()