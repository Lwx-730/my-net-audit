# my-net-audit

![CI](https://github.com/Lwx-730/my-net-audit/actions/workflows/ci.yml/badge.svg)

一个基于 Scapy 原始包的四合一网络探测工具：TCP SYN 端口状态细分、UDP 端口探测、ICMP 存活发现、TTL 推断操作系统。命令行传参、线程池并发、结果有序输出、支持 text/json/csv，只依赖 Scapy。

> 本项目从零实现，设计参考了 [ReddyyZ/astsu](https://github.com/ReddyyZ/astsu)，吸收其「UDP 端口判定」与「TTL 推断 OS」两项能力，并修复原版的串行慢、安装污染系统、崩溃 bug 等问题。仅用于扫描自己拥有或已获授权的设备。

## 特性

- 四种模式：`tcp`（SYN 半开，细分 open/closed/filtered）、`udp`（open/open|filtered/closed/filtered）、`icmp`（存活 + TTL）、`os`（按 TTL 推断 OS）
- 只依赖 `scapy` 一个包，服务名用标准库 `getservbyport`，不需要 2.5 MB 外部指纹库
- 线程池并发（`ThreadPoolExecutor`），默认 50 线程，修掉原版全串行的性能缺陷
- 秒起：不强制 sleep、不依赖连 `8.8.8.8` 获取本机 IP
- 严格 `ipaddress` 目标校验 + 任务上限保护，友好报错，不崩溃
- 结果有序输出，支持 `text` / `json` / `csv`，支持 `Ctrl+C` 友好中断
- 52 个自包含单元测试（mock 掉 Scapy），无需 root / 网络 / Scapy 即可在 CI 运行

## 环境

- Ubuntu 24.04 LTS / Python 3.12（Python 3.8+ 均可）
- 需要 root 权限（构造原始包）
- 单依赖：`sudo apt install python3-scapy -y`（或 `pip install -r requirements.txt`）

## 用法

```bash
# TCP SYN 端口状态（默认模式，细分 open/closed/filtered）
sudo python3 scanner.py 192.168.221.2 -m tcp -p 22,80,443

# UDP 端口探测
sudo python3 scanner.py 192.168.221.2 -m udp -p 53,123,161

# ICMP 存活发现 + TTL
sudo python3 scanner.py 192.168.221.2 -m icmp

# 按 TTL 推断操作系统
sudo python3 scanner.py 192.168.221.2 -m os

# 导出 JSON / CSV
sudo python3 scanner.py 192.168.221.2 -m tcp -p 1-1024 -o json > result.json
```

参数说明：

| 参数 | 含义 | 默认值 |
|---|---|---|
| `target` | 目标 IP 或 CIDR（必填） | — |
| `-m, --mode` | `tcp` / `udp` / `icmp` / `os` | tcp |
| `-p, --ports` | tcp/udp 模式的端口（逗号列表或 `1-1024` 区间） | 22,80,443 |
| `-t, --timeout` | 单次探测超时（秒） | 1.0 |
| `-w, --workers` | 最大并发线程数 | 50 |
| `-o, --output` | `text` / `json` / `csv` | text |
| `-h, --help` | 帮助信息 | — |

> **Scapy 探测注意**：不要用 `127.0.0.1` 或本机自己的 IP 测试，发往本机的包走 `lo` 回环，Scapy 默认在 `ens33` 抓包，收发接口对不上会恒为 0 结果。请扫**网关或其他主机**（如 `ip route` 里的 `default via` 地址）。

## 设计

四模式共用一条流水线，判据逻辑抽成纯函数便于单测：

```
parse_args()          -> 解析命令行参数
parse_targets()       -> ipaddress 展开单 IP / CIDR，含上限保护
parse_ports()         -> 端口列表/区间解析，升序去重
check_root()          -> 校验 root + Scapy
  probe 层（发包）:
    icmp_probe()       -> sr1(IP/ICMP)，Echo Reply(type=0) 存活，带回包 TTL
    tcp_syn_probe()    -> sr1(IP/TCP(flags=S))，classify_tcp_flags()
    udp_probe()        -> sr1(IP/UDP)，classify_udp_reply()
  classify 层（纯逻辑，可单测）:
    classify_tcp_flags()   -> 0x12=open, 0x14=closed, 其他=filtered
    classify_udp_reply()   -> 无 ICMP=open|filtered, ICMP 3/3=closed, 其他=filtered
    guess_os()             -> TTL≤64 Linux/Unix, ≤128 Windows, >128 网络设备
scan()                -> 线程池并发，as_completed 收集，结果按 IP/端口排序
format_output()       -> text / json / csv
main()                -> 串联、计时、输出
```

**为什么把判据拆成纯函数**：`classify_*` / `guess_os` 只处理整数，不碰 Scapy，单测能直接断言；探测函数只负责造包、发包、提取字段。这样即使 CI 上没有 root、不能乱发网络包，也能把判据逻辑测透。

## 踩坑记录

复现参考项目并重写过程中真实遇到的问题：

1. **仓库名 404**：参考项目用户名是 `ReddyyZ`（两个 y），最初记成 `ReddyZ` 导致 404。
2. **依赖又冷又重**：原版 `requirements.txt` 含 `nmap_vscan`、`rpycolors` 等冷门包 + 2.5 MB `service_probes` 指纹库，国内 pip 难装。→ 只留 `scapy`，服务名用标准库 `getservbyport`。
3. **install.py 污染系统**：原版安装脚本往 `/usr/share/astsu`、`/usr/bin/astsu`、`C:\Windows\System32\` 写文件。→ 本项目无需安装，直接 `python3 scanner.py` 运行。
4. **启动强制等 4.5 秒 + 依赖外网**：原版 `print_figlet()` 每次 `sleep(4.5)`，且靠 `connect(("8.8.8.8",80))` 拿本机 IP。→ 秒起、不依赖外网。
5. **全串行扫描**：原版无并发，`-sA` 扫 0~65535 每个 timeout 5s，最坏几十小时。→ `ThreadPoolExecutor` 并发。
6. **真 bug `-sP` KeyError**：单端口模式下 `handle_port_response` 用 `port=start` 取 `response[port]`，但默认扫 80，`KeyError` 崩溃；另有 `range(start,end)` 不含 end、`sys.stdout=None` 无 `try/finally` 等缺陷。→ 严格参数校验 + 异常兜底 + 边界包含 end。
7. **Scapy 扫本机恒为 0**：发往 `127.0.0.1` 或本机 IP 的包走 `lo`，Scapy 默认抓包在 `ens33`，收发接口对不上，等满超时返回空。→ 扫网关/其他主机验证（项目 2 同款坑）。
8. **TTL 判 OS 的原理局限**：初始 TTL 常见 64/128/255，但回包每经一跳减 1，多跳路由会让 TTL 变小导致误判，只能粗略参考。

## 与参考项目的对比

| 维度 | ReddyyZ/astsu | my-net-audit |
|---|---|---|
| 依赖 | 5 个包 + 2.5 MB 指纹库 | 仅 `scapy` |
| 安装 | install.py 改系统目录 | 无需安装 |
| 并发 | 全串行 | ThreadPoolExecutor |
| 启动 | sleep 4.5s + 连 8.8.8.8 | 秒起、不依赖外网 |
| 健壮性 | `-sP` KeyError、stdout 置空、边界 bug | 严格校验 + 异常兜底 |
| 服务名 | 2.5 MB 外部指纹库 | 标准库 `getservbyport` |
| 输出 | 纯 print | 有序 + text/json/csv |
| 测试 / CI | 无 | 52 个 mock 单元测试 + GitHub Actions |

## 项目结构

```
my-net-audit/
├── scanner.py                  # 主程序（四模式 + 纯逻辑判据，仅依赖 scapy）
├── tests/
│   └── test_scanner.py         # 52 个单元测试（mock Scapy，无需 root/网络）
├── .github/workflows/ci.yml    # GitHub Actions：push/PR 自动跑语法检查 + 测试
├── .gitignore                  # 忽略 __pycache__、输出文件等
├── LICENSE                     # MIT 许可证
├── requirements.txt            # 唯一依赖 scapy
├── assets/
│   └── demo.png                # 运行截图（可选）
└── README.md
```

## 测试

标准库 `unittest`，无需 pytest，不依赖 root / 网络 / Scapy：

```bash
python3 -m unittest discover -s tests -v
```

CI 已配置 `.github/workflows/ci.yml`：每次 push 到 `main` 或提 PR，会在 Python 3.10 / 3.11 / 3.12 三个版本上自动跑 `py_compile` + 全部单元测试，README 顶部徽章显示通过状态。

## License

[MIT](LICENSE)
