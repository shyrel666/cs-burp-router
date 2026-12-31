# ProxyBridge 4.3.0 多配置与 RFC 1929 实测

**T3.2 裁决为 Go，T3.3 采用路径 A。** 2026-12-31 在 Windows x64 上，仓库内的 CLI 将两个不同进程对同一地址、同一端口的 TCP 请求送到同一个 SOCKS5 监听器。两个连接的用户名、密码、HTTP 首行均与各自的规则一致。两个客户端都收到 mock 返回的 `MOCK`。

| 规则及配置 ID | mock 收到的用户名 | 一次性测试密码 | 同一条 TCP 连接上的 HTTP 首行 |
| --- | --- | --- | --- |
| 1 | `csbr-p3-a.exe` | `test-1` | `GET /csbr-p3-a.exe HTTP/1.1` |
| 2 | `csbr-p3-b.exe` | `test-2` | `GET /csbr-p3-b.exe HTTP/1.1` |

## 判据与实现边界

- 两次 greeting 均为 `05 02 00 02`。服务端需要优先选 `05 02` 才能获得凭证。认证帧以 `01 0d` 开始，随后是 13 字节用户名、`06` 和 6 字节密码。服务端回 `01 00` 后再解码请求。
- 仅统计 `05 01 00 01 7f 00 00 01 48 e9`（CONNECT 到 127.0.0.1:18665）且带对应 HTTP 标记的请求。`05 03` 是启动及运行期间的 UDP ASSOCIATE 探测，返回 0x07，排除在 TCP 证据外。仅凭 CLI 加载两项配置或仅看到两次认证都不足以通过。
- 若缺失任一 TCP 样本、凭证串线或不提供 0x02，本次门禁不能通过。实测两条均通过，运行时为每个进程生成独立配置，按 ID 绑定，使用随机内部口令校验来源名。普通 SOCKS5 保留 0x00。RFC 1929 不传目标进程 PID，同名实例无法区分。运行时保持 `--verbose 1`，无需解析连接日志。
- 结果覆盖本地二进制、两个 ASCII 名和纯 IP 回环测试。未测任意数量配置上限、其他版本或任意 Unicode 名。RFC 1929 用户名限 255 字节。测试口令仅用于本次复现，不用于产品。

## 复现

1. 在 Windows x64 仓库根目录，确认未运行其他 ProxyBridge 实例。使用管理员权限、系统自带 curl.exe、Python 3 标准库。普通权限试跑的原始错误为 `ERROR: Administrator privileges required.`，退出码 1，mock 收到 0 次握手。
2. 将下方 Python 代码块保存为临时文件 `spike.py`，保持仓库根为当前目录，执行 `python -I -u spike.py`。程序读取仓库样例，生成临时 JSON Profile，使用两份名字不同的系统 curl，显式禁用 curl 自身代理。目标 socket 只绑定不监听，只有 mock 可以返回成功。测试专用规则限制到回环 IP 和本次目标端口，并打开 `LocalhostViaProxy`。正式接管仍默认排除回环。
3. 程序输出实际 Profile、CLI 路径与 SHA-256、启动参数、CLI 合并输出和 mock 原始十六进制。端口、PID、临时目录会变化。等待就绪后顺序发两个请求，最后显式调用 `terminate()`，所以末尾 `CLI exit 1` 是采集程序结束长驻 CLI 的结果。客户端退出码均为 0。临时目录随脚本退出清理。
4. CLI 会加载 WinDivert，并可能自行新增 Windows 防火墙入站规则。运行前后核对该程序路径的规则与防火墙事件，只清理本次新增项。复现脚本不修改已有规则。

## 实测输出

下方保留原始握手、请求、响应和 CLI 输出。仅移除一行与实验无关的其他进程 Direct 连接，统一换行。CLI 路径与散列见首行。

```text
CLI D:\Pycharm Project\cs-burp-router\third_party\proxybridge\ProxyBridge_CLI.exe dcfffb8515603db5fd3b52674c52cce29ebe6f048d726587595d99aa2e219c0a
Version: 4.3.0
admin 1
profile {"Version": "1.0", "Name": "CSBR Spike", "IsTrafficLoggingEnabled": true, "AutoClearConnectionLogs": true, "LogEveryConnection": true, "Language": "en", "CloseToTray": true, "FontZoom": 100, "NextProxyConfigId": 3, "ProxyConfigs": [{"Id": 1, "Name": "Local1", "Type": "SOCKS5", "Host": "127.0.0.1", "Port": "18664", "Username": "csbr-p3-a.exe", "Password": "test-1", "SendDomainToProxy": false}, {"Id": 2, "Name": "Local2", "Type": "SOCKS5", "Host": "127.0.0.1", "Port": "18664", "Username": "csbr-p3-b.exe", "Password": "test-2", "SendDomainToProxy": false}], "ProxyRules": [{"Name": "Rule1", "ProcessName": "csbr-p3-a.exe", "TargetHosts": "127.0.0.1", "TargetPorts": "18665", "TargetDomains": "", "Protocol": "TCP", "Action": "PROXY", "IsEnabled": true, "LocalhostViaProxy": true, "ProxyConfigId": 1}, {"Name": "Rule2", "ProcessName": "csbr-p3-b.exe", "TargetHosts": "127.0.0.1", "TargetPorts": "18665", "TargetDomains": "", "Protocol": "TCP", "Action": "PROXY", "IsEnabled": true, "LocalhostViaProxy": true, "ProxyConfigId": 2}], "LogFilters": []}
launch "D:\Pycharm Project\cs-burp-router\third_party\proxybridge\ProxyBridge_CLI.exe" --profile C:\Users\LENOVO\AppData\Local\Temp\tmpc7p3osvw\probe.pbprofile --verbose 3

  ____                        ____       _     _
 |  _ \ _ __ _____  ___   _  | __ ) _ __(_) __| | __ _  ___
 | |_) | '__/ _ \ \/ / | | | |  _ \| '__| |/ _` |/ _` |/ _ \
 |  __/| | | (_) >  <| |_| | | |_) | |  | | (_| | (_| |  __/
 |_|   |_|  \___/_/\_\\__, | |____/|_|  |_|\__,_|\__, |\___|
                      |___/                      |___/  V4.3.0

  Universal proxy client for Windows applications

	Author: Sourav Kalal/InterceptSuite
	GitHub: https://github.com/InterceptSuite/ProxyBridge

Loading profile: C:\Users\LENOVO\AppData\Local\Temp\tmpc7p3osvw\probe.pbprofile
  Proxy configs : 2
  Rules         : 2

Loading ProxyBridgeCore.dll...
  DLL loaded.

Proxy configurations:
  [1] SOCKS5  127.0.0.1:18664  (id=1)
  [2] SOCKS5  127.0.0.1:18664  (id=2)

Rules:
  [1] csbr-p3-a.exe                127.0.0.1              18665          *                    TCP  PROXY
  [2] csbr-p3-b.exe                127.0.0.1              18665          *                    TCP  PROXY
  2 added, 0 failed

Starting ProxyBridge...
[LOG]  Added proxy config ID 1: 127.0.0.1:18664 (type 1)
[LOG]  Added proxy config ID 2: 127.0.0.1:18664 (type 1)
[LOG]  Added rule ID: 1 for process 'csbr-p3-a.exe' (Protocol: 0, Action: 0, ProxyConfigId: 1, Domains: *)
[LOG]  Added rule ID: 2 for process 'csbr-p3-b.exe' (Protocol: 0, Action: 0, ProxyConfigId: 2, Domains: *)
[LOG]  Local proxy IPv6 listening on [::]:34010
[LOG]  Local proxy listening on port 34010
greeting 05020002
auth 010d637362722d70332d612e65786506746573742d31 b'csbr-p3-a.exe' b'test-1'
request 05030001000000000000
greeting 05020002
auth 010d637362722d70332d622e65786506746573742d32 b'csbr-p3-b.exe' b'test-2'
request 05030001000000000000
[LOG]  UDP relay listening on port 34011
[LOG]  Windows Firewall: added an inbound allow rule for D:\Pycharm Project\cs-burp-router\third_party\proxybridge\ProxyBridge_CLI.exe on all network profiles (needed for VPN and Public networks)
ProxyBridge is running. Press Ctrl+C to stop.

[LOG]  ProxyBridge started
[LOG]  Local relay: localhost:34010
[LOG]  Proxy config ID 1: SOCKS5 127.0.0.1:18664
[LOG]  Proxy config ID 2: SOCKS5 127.0.0.1:18664
[LOG]  Rule: csbr-p3-a.exe -> PROXY
[LOG]  Rule: csbr-p3-b.exe -> PROXY
[LOG]  Process lookup: socket events active (first: PID 4, local port 39589)
[CONN] csbr-p3-a.exe (PID:15328) -> 127.0.0.1:18665 via Proxy SOCKS5://127.0.0.1:18664
[LOG]  [PACKET] Loopback redirect: 127.x.x.x:41752 -> 127.x.x.x:18665 (relay port 34010)
greeting 05020002
auth 010d637362722d70332d612e65786506746573742d31 b'csbr-p3-a.exe' b'test-1'
[LOG]  SOCKS5: Authentication successful
request 050100017f00000148e9
payload b'GET /csbr-p3-a.exe HTTP/1.1\r\n'
csbr-p3-a.exe 0 b'MOCK' b''
[CONN] csbr-p3-b.exe (PID:25384) -> 127.0.0.1:18665 via Proxy SOCKS5://127.0.0.1:18664
[LOG]  [PACKET] Loopback redirect: 127.x.x.x:41754 -> 127.x.x.x:18665 (relay port 34010)
greeting 05020002
auth 010d637362722d70332d622e65786506746573742d32 b'csbr-p3-b.exe' b'test-2'
[LOG]  SOCKS5: Authentication successful
request 050100017f00000148e9
payload b'GET /csbr-p3-b.exe HTTP/1.1\r\n'
[LOG]  [PACKET] Loopback redirect: 127.x.x.x:41754 -> 127.x.x.x:18665 (relay port 34010)
csbr-p3-b.exe 0 b'MOCK' b''
greeting 05020002
auth 010d637362722d70332d612e65786506746573742d31 b'csbr-p3-a.exe' b'test-1'
request 05030001000000000000
greeting 05020002
auth 010d637362722d70332d622e65786506746573742d32 b'csbr-p3-b.exe' b'test-2'
request 05030001000000000000
CLI exit 1 seen [(b'csbr-p3-a.exe', b'test-1', b'GET /csbr-p3-a.exe HTTP/1.1\r\n'), (b'csbr-p3-b.exe', b'test-2', b'GET /csbr-p3-b.exe HTTP/1.1\r\n')]

```

## 本次采集脚本

```python
import ctypes, hashlib, json, os, shutil, socket, socketserver, subprocess as sp
import tempfile, threading, time
from pathlib import Path

cli = Path("third_party/proxybridge/ProxyBridge_CLI.exe").resolve(strict=True)
print("CLI", cli, hashlib.sha256(cli.read_bytes()).hexdigest())
print(sp.check_output([cli, "--version"]).decode().strip().splitlines()[-1])
print("admin", ctypes.windll.shell32.IsUserAnAdmin())
names = ["csbr-p3-a.exe", "csbr-p3-b.exe"]
seen = []

class Socks(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(4)
        read, send = self.rfile.read, self.wfile.write
        hdr = read(2)
        if len(hdr) != 2: return
        methods = read(hdr[1])
        print("greeting", (hdr+methods).hex())
        user = pwd = b""
        if 2 in methods:
            send(b"\x05\x02")
            auth = read(2)
            user = read(auth[1])
            size = read(1)
            pwd = read(size[0])
            print("auth", (auth+user+size+pwd).hex(), user, pwd)
            send(b"\x01\x00")
        else:
            send(b"\x05\x00")
        hdr = read(4)
        if len(hdr) != 4: return
        addr = read(1) if hdr[3] == 3 else b""
        req = hdr+addr+read((addr[0] if addr else 4 if hdr[3]==1 else 16)+2)
        print("request", req.hex())
        if hdr[1] != 1:
            send(bytes([5,7,0,1])+bytes(6))
            return
        send(bytes([5,0,0,1])+bytes(6))
        line = self.rfile.readline(1024)
        print("payload", line)
        seen.append((user,pwd,line))
        send(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nMOCK")

with tempfile.TemporaryDirectory() as folder, socketserver.ThreadingTCPServer(("127.0.0.1",0), Socks) as srv, socket.socket() as target:
    work = Path(folder)
    target.bind(("127.0.0.1", 0))
    port = target.getsockname()[1]  # bound but never listening
    threading.Thread(target=srv.serve_forever,daemon=True).start()
    cfg = json.loads(Path("docs/proxybridge/test.pbprofile").read_text())
    cfg.update(Name="CSBR Spike", NextProxyConfigId=3, LogEveryConnection=True)
    cfg["ProxyConfigs"] = [dict(cfg["ProxyConfigs"][0], Id=i, Name=f"Local{i}", Port=str(srv.server_address[1]), Username=n, Password=f"test-{i}", SendDomainToProxy=False) for i,n in enumerate(names,1)]
    cfg["ProxyRules"] = [dict(cfg["ProxyRules"][0], Name=f"Rule{i}", ProcessName=n, TargetDomains="", TargetHosts="127.0.0.1", TargetPorts=str(port), LocalhostViaProxy=True, IsEnabled=True, ProxyConfigId=i) for i,n in enumerate(names,1)]
    profile = work/"probe.pbprofile"
    profile.write_text(json.dumps(cfg,indent=2))
    print("profile",json.dumps(cfg))
    for n in names:
        shutil.copyfile(Path(os.environ["SystemRoot"])/"System32"/"curl.exe",work/n)
    args = [cli,"--profile",profile,"--verbose","3"]
    print("launch",sp.list2cmdline(args),flush=True)
    proc = sp.Popen(args,stdout=sp.PIPE,stderr=sp.STDOUT)
    ready = threading.Event()
    def capture():
        for raw in proc.stdout:
            line = raw.decode(errors="replace").rstrip()
            print(line,flush=True)
            if "proxybridge started" in " ".join(line.lower().split()): ready.set()
        ready.set()
    reader = threading.Thread(target=capture)
    reader.start()
    try:
        ready.wait(12)
        time.sleep(.4)
        if proc.poll() is None:
            for n in names:
                out = sp.run([work/n,"-q","--noproxy","*","-sS","--max-time","4",f"http://127.0.0.1:{port}/{n}"],capture_output=True)
                print(n,out.returncode,out.stdout,out.stderr)
            time.sleep(.4)
    finally:
        if proc.poll() is None: proc.terminate()
        reader.join()
        print("CLI exit",proc.wait(),"seen",seen)
        srv.shutdown()
```

## T3.3 实现后的补充验证

通过临时 Go 集成测试接入实际的 `bridge.Manager`、`socks5.Server` 和同一仓库 CLI。测试 Runner 将生成的两条规则限制在本机 HTTP 回显服务器地址、端口，并启用回环。其余字段使用产品生成值，包括随机口令，日志级别为 1。启用全局直连以避免依赖外部 Burp。两份系统 curl 都收到了各自的回显，`OnConnStart` 记录的名称正确，PID 为 0（JSON 中省略）。停止 CLI 后已清理本次 CLI 新增的防火墙规则，保留原有规则。

```text
=== RUN   TestLiveLoopback
    phase3_live_test.go:62: name=csbr-p3-a.exe pid=0 action=Direct echo=/csbr-p3-a.exe
    phase3_live_test.go:62: name=csbr-p3-b.exe pid=0 action=Direct echo=/csbr-p3-b.exe
--- PASS: TestLiveLoopback (0.73s)
PASS
```
