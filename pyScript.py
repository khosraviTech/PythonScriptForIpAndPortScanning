import socket
import threading
import queue
import csv
import ipaddress
import argparse
import time

# ---------- Result class ----------
class Result:
    def __init__(self, ip, port, proto, status):
        self.ip = ip
        self.port = port
        self.proto = proto
        self.status = status

# ---------- IP list from CIDR or single host ----------
def ips_from_cidr(cidr):
    try:
        if '/' in cidr:
            net4 = ipaddress.ip_network(cidr, strict=False)
            return [str(ip) for ip in net4.hosts()]
        else:
            return [str(socket.gethostbyname(cidr))]
    except Exception as e:
        print(f"Invalid target: {e}")
        return []

# ---------- Parse ports ----------
def parse_ports(port_str):
    ports = set()
    parts = port_str.split(',')
    for p in parts:
        p = p.strip()
        if '-' in p:
            start, end = map(int, p.split('-'))
            ports.update(range(start, end+1))
        else:
            ports.add(int(p))
    return [p for p in ports if 1 <= p <= 65535]

# ---------- TCP worker ----------
def tcp_worker(job_queue, out_queue, timeout):
    while True:
        try:
            ip, port = job_queue.get(timeout=1)
        except queue.Empty:
            break
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((ip, port))
            out_queue.put(Result(ip, port, "TCP", "open"))
        except:
            out_queue.put(Result(ip, port, "TCP", "closed"))
        job_queue.task_done()

# ---------- UDP worker ----------
def udp_worker(job_queue, out_queue, timeout):
    while True:
        try:
            ip, port = job_queue.get(timeout=1)
        except queue.Empty:
            break
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.sendto(b'ping', (ip, port))
                try:
                    s.recvfrom(1024)
                    out_queue.put(Result(ip, port, "UDP", "open"))
                except socket.timeout:
                    out_queue.put(Result(ip, port, "UDP", "open|filtered"))
        except Exception as e:
            out_queue.put(Result(ip, port, "UDP", f"error"))
        job_queue.task_done()

# ---------- Main ----------
def main():
    parser = argparse.ArgumentParser(description="TCP/UDP Scanner")
    parser.add_argument("--target", required=True, help="Target IP or CIDR")
    parser.add_argument("--ports", required=True, help="Comma-separated ports, e.g., 22,80,443 or 20-25")
    parser.add_argument("--concurrency", type=int, default=50, help="Number of threads per protocol")
    parser.add_argument("--timeout", type=float, default=0.8, help="Timeout per probe in seconds")
    parser.add_argument("--out", default="scan_results.csv", help="CSV output file")
    args = parser.parse_args()

    ips = ips_from_cidr(args.target)
    if not ips:
        return

    ports = parse_ports(args.ports)
    if not ports:
        print("No valid ports specified")
        return

    tcp_queue = queue.Queue()
    udp_queue = queue.Queue()
    out_queue = queue.Queue()

    # Fill queues
    for ip in ips:
        for port in ports:
            tcp_queue.put((ip, port))
            udp_queue.put((ip, port))

    # Start TCP threads
    tcp_threads = []
    for _ in range(args.concurrency):
        t = threading.Thread(target=tcp_worker, args=(tcp_queue, out_queue, args.timeout))
        t.start()
        tcp_threads.append(t)

    # Start UDP threads
    udp_threads = []
    for _ in range(args.concurrency):
        t = threading.Thread(target=udp_worker, args=(udp_queue, out_queue, args.timeout))
        t.start()
        udp_threads.append(t)

    # Wait for completion
    for t in tcp_threads:
        t.join()
    for t in udp_threads:
        t.join()

    # Write CSV
    with open(args.out, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(["IP", "Port", "Proto", "Status"])
        while not out_queue.empty():
            r = out_queue.get()
            writer.writerow([r.ip, r.port, r.proto, r.status])

    print(f"Scan complete. Results saved to {args.out}")

if __name__ == "__main__":
    main()
