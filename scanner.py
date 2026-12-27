#!/usr/bin/env python3
"""my-net-audit: TCP SYN / UDP / ICMP / TTL-OS prober built with Scapy.

Only scan hosts you own or are explicitly authorized to test.
"""

import argparse
import ipaddress
import json
import os
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

# Scapy 可能未安装（例如纯逻辑单元测试环境），此时延迟到真正发包时报错
try:
    from scapy.all import ICMP, IP, TCP, UDP, sr1
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    # 占位名，保证模块符号始终存在（测试可 patch，真正发包由 check_root 拦住）
    IP = TCP = UDP = ICMP = sr1 = None


MAX_JOBS = 65536


def parse_args(argv=None):
    """1. 解析命令行参数。返回 argparse.Namespace。"""
    parser = argparse.ArgumentParser(
        description="Port state & OS fingerprint prober using Scapy (needs root)."
    )
    parser.add_argument("target", help="Target IP or CIDR, e.g. 192.168.1.10 or 192.168.1.0/24")
    parser.add_argument("-m", "--mode", choices=["tcp", "udp", "icmp", "os"], default="tcp",
                        help="Probe mode: tcp/udp port state, icmp alive, os by TTL (default: tcp)")
    parser.add_argument("-p", "--ports", default="22,80,443",
                        help="Ports for tcp/udp modes: comma list or range, e.g. 22,80,443 or 1-1024")
    parser.add_argument("-t", "--timeout", type=float, default=1.0,
                        help="Per-probe timeout in seconds (default: 1.0)")
    parser.add_argument("-w", "--workers", type=int, default=50,
                        help="Max concurrent threads (default: 50)")
    parser.add_argument("-o", "--output", choices=["text", "json", "csv"], default="text",
                        help="Output format (default: text)")
    return parser.parse_args(argv)


def check_root():
    """2. 原始包构造需要 root；返回 (是否通过, 原因)。"""
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return False, "root privileges required (try: sudo python3 scanner.py ...)"
    if not SCAPY_AVAILABLE:
        return False, "Scapy not installed (try: sudo apt install python3-scapy)"
    return True, ""


def parse_targets(target):
    """3. 把单 IP 或 CIDR 展开为 IPv4 字符串列表；非法输入抛 ValueError。"""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError as exc:
        raise ValueError("invalid target '%s'" % target) from exc
    if net.version != 4:
        raise ValueError("only IPv4 targets are supported")
    hosts = [str(ip) for ip in net.hosts()]
    if not hosts:
        raise ValueError("target contains no usable host addresses")
    if len(hosts) > MAX_JOBS:
        raise ValueError("target too large (%d hosts), narrow the CIDR" % len(hosts))
    return hosts


def parse_ports(spec):
    """4. 解析端口列表/范围，返回升序去重的整数列表。"""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            try:
                low, high = part.split("-", 1)
                low, high = int(low), int(high)
            except ValueError as exc:
                raise ValueError("invalid port range '%s'" % part) from exc
            if not (1 <= low <= high <= 65535):
                raise ValueError("port range out of bounds '%s'" % part)
            ports.update(range(low, high + 1))
        else:
            try:
                p = int(part)
            except ValueError as exc:
                raise ValueError("invalid port '%s'" % part) from exc
            if not (1 <= p <= 65535):
                raise ValueError("port out of bounds %d" % p)
            ports.add(p)
    if not ports:
        raise ValueError("no valid ports specified")
    return sorted(ports)


def get_service(port, proto="tcp"):
    """5. 用系统服务表查端口对应服务名，查不到返回 unknown。"""
    try:
        return socket.getservbyport(port, proto)
    except OSError:
        return "unknown"


def guess_os(ttl):
    """6. 纯逻辑：按回包 TTL 推断操作系统。

    原理：不同系统初始 TTL 常见值不同（Linux/Unix 64、Windows 128、网络设备 255），
    回包每经一跳减 1，所以按「上界」归类。经多跳路由会失真，仅作粗略参考。
    """
    if ttl is None:
        return "unknown"
    if ttl <= 64:
        return "Linux/Unix (TTL~64)"
    if ttl <= 128:
        return "Windows (TTL~128)"
    return "Network device (TTL~255)"


def classify_tcp_flags(flags):
    """7a. 纯逻辑：TCP SYN 探测的回包 flags -> 端口状态。"""
    if flags is None:
        return "filtered"
    flags = int(flags)
    if flags == 0x12:  # SYN-ACK
        return "open"
    if flags == 0x14:  # RST-ACK
        return "closed"
    return "filtered"


def classify_udp_reply(icmp_type, icmp_code):
    """7b. 纯逻辑：UDP 探测的回包 ICMP 类型 -> 端口状态。

    UDP 无连接，判定是反推：
    - 无 ICMP 应答 -> open|filtered（可能开放，也可能被防火墙静默丢弃）
    - ICMP type=3 code=3 (Port Unreachable) -> closed
    - 其他 ICMP 不可达 -> filtered
    """
    if icmp_type is None:
        return "open|filtered"
    if icmp_type == 3 and icmp_code == 3:
        return "closed"
    return "filtered"


def icmp_probe(ip, timeout):
    """8a. ICMP Echo 探测，返回 (alive, ttl)。收到 Echo Reply(type=0) 才算存活。"""
    try:
        reply = sr1(IP(dst=ip) / ICMP(), timeout=timeout, verbose=0)
    except OSError:
        return False, None
    if reply is None or not reply.haslayer(ICMP) or reply[ICMP].type != 0:
        return False, None
    ttl = reply[IP].ttl if reply.haslayer(IP) else None
    return True, ttl


def tcp_syn_probe(ip, port, timeout):
    """8b. TCP SYN 半开探测，返回 open / closed / filtered。"""
    try:
        reply = sr1(IP(dst=ip) / TCP(dport=port, flags="S"), timeout=timeout, verbose=0)
    except OSError:
        return "filtered"
    if reply is None or not reply.haslayer(TCP):
        return "filtered"
    return classify_tcp_flags(reply[TCP].flags)


def udp_probe(ip, port, timeout):
    """8c. UDP 探测，返回 open / open|filtered / closed / filtered。"""
    try:
        reply = sr1(IP(dst=ip) / UDP(dport=port), timeout=timeout, verbose=0)
    except OSError:
        return "open|filtered"
    if reply is None:
        return "open|filtered"
    if reply.haslayer(UDP):
        return "open"
    if reply.haslayer(ICMP):
        return classify_udp_reply(int(reply[ICMP].type), int(reply[ICMP].code))
    return "open|filtered"


def scan(targets, mode, ports, timeout, workers):
    """9. 线程池并发调度，返回结构化结果字典列表。四种模式共用这一套框架。"""
    results = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        if mode in ("icmp", "os"):
            futures = {pool.submit(icmp_probe, ip, timeout): ip for ip in targets}
            for fut in as_completed(futures):
                alive, ttl = fut.result()
                if not alive:
                    continue
                ip = futures[fut]
                row = {"ip": ip, "ttl": ttl}
                if mode == "os":
                    row["os"] = guess_os(ttl)
                results.append(row)
        else:
            probe = tcp_syn_probe if mode == "tcp" else udp_probe
            jobs = [(ip, p) for ip in targets for p in ports]
            futures = {pool.submit(probe, ip, p, timeout): (ip, p) for ip, p in jobs}
            for fut in as_completed(futures):
                ip, port = futures[fut]
                state = fut.result()
                results.append({
                    "ip": ip, "port": port, "state": state,
                    "service": get_service(port, mode),
                })
    return results


def format_output(results, mode, fmt):
    """10. 把结果列表格式化为 text / json / csv 字符串。"""
    if fmt == "json":
        return json.dumps(results, indent=2, ensure_ascii=False)
    if fmt == "csv":
        if not results:
            return ""
        buf = []
        fields = list(results[0].keys())
        buf.append(",".join(fields))
        for row in results:
            buf.append(",".join(str(row[f]) for f in fields))
        return "\n".join(buf)
    # text
    lines = []
    for r in results:
        if mode == "icmp":
            lines.append("%-16s alive   ttl=%s" % (r["ip"], r["ttl"]))
        elif mode == "os":
            lines.append("%-16s ttl=%-4s %s" % (r["ip"], r["ttl"], r["os"]))
        else:
            lines.append("%-16s port %-6d %-13s %s" % (r["ip"], r["port"], r["state"], r["service"]))
    return "\n".join(lines)


def main(argv=None):
    """11. 串联全流程：解析 -> 校验 -> 计时 -> 扫描 -> 排序 -> 输出。"""
    args = parse_args(argv)
    ok, reason = check_root()
    if not ok:
        print("Error: %s" % reason, file=sys.stderr)
        return 1
    try:
        targets = parse_targets(args.target)
        ports = parse_ports(args.ports) if args.mode in ("tcp", "udp") else []
        if args.timeout <= 0 or args.workers <= 0:
            raise ValueError("timeout and workers must be positive")
        if args.mode in ("tcp", "udp") and len(targets) * len(ports) > MAX_JOBS:
            raise ValueError("too many probe jobs (%d), narrow targets or ports"
                             % (len(targets) * len(ports)))
    except ValueError as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 2

    print("Scanning %d host(s) in %s mode, timeout %.2fs, %d workers..."
          % (len(targets), args.mode, args.timeout, args.workers), file=sys.stderr)
    start = time.monotonic()
    try:
        results = scan(targets, args.mode, ports, args.timeout, args.workers)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    elapsed = time.monotonic() - start
    results.sort(key=lambda r: (ipaddress.ip_address(r["ip"]), r.get("port", 0)))
    output = format_output(results, args.mode, args.output)
    if output:
        print(output)
    print("Found %d result(s) in %.2fs" % (len(results), elapsed), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
