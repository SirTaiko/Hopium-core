"""Both authenticated protocols in both CLI roles with a Windows TUN on the client."""
import argparse
import contextlib
import ctypes
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import uuid

sys.path.insert(0,str(Path(__file__).parent))
from windows_tun import DEST, TUN_IP, echo, powershell, process, snapshot, tun_index, wait_ready


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]


def listening(port):
    with socket.socket() as s:
        s.settimeout(.2)
        return s.connect_ex(("127.0.0.1", port))==0


def run(native, reference):
    if os.name!="nt" or not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("an elevated isolated Windows VM is required")
    if tun_index() or powershell(f"(Get-NetRoute -DestinationPrefix '{DEST}/32' -ErrorAction SilentlyContinue).InterfaceIndex"):
        raise RuntimeError("test prefix or test interface address already exists")
    before=snapshot()
    # Upstream's system TUN creates its own per-application firewall rule.
    # Limit cleanup to new rules for this exact reference binary.
    name=("sing-tun ("+str(reference)+")").replace("'","''")
    rule_query=f"Get-NetFirewallRule -DisplayName '{name}' -PolicyStore PersistentStore -ErrorAction SilentlyContinue"
    saved=set(powershell(f"({rule_query}).Name").splitlines())
    with contextlib.ExitStack() as fixtures:
        def clean_peer_rule():
            current=set(powershell(f"({rule_query}).Name").splitlines())
            for key in current-saved:
                key=key.replace("'","''")
                powershell(f"{rule_query} | Where-Object Name -eq '{key}' | Remove-NetFirewallRule")
            wait_ready(lambda:set(powershell(f"({rule_query}).Name").splitlines())==saved,seconds=15)
        fixtures.callback(clean_peer_rule)
        work=Path(fixtures.enter_context(tempfile.TemporaryDirectory()))
        key,cert=work/"key.pem",work/"cert.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=localhost",
                        "-addext","subjectAltName=DNS:localhost","-addext","basicConstraints=critical,CA:FALSE",
                        "-keyout",key,"-out",cert],check=True,capture_output=True)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key);tls.set_alpn_protocols(["h2","http/1.1"])
        class Cover(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    self.request.settimeout(4)
                    with tls.wrap_socket(self.request,server_side=True) as s:s.recv(1)
                except OSError:pass
        cover=fixtures.enter_context(socketserver.ThreadingTCPServer(("127.0.0.1",0),Cover));cover.daemon_threads=True
        threading.Thread(target=cover.serve_forever,daemon=True).start();fixtures.callback(cover.shutdown)
        sinks=[]
        for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
            s=fixtures.enter_context(socket.socket(type=kind));s.bind(("127.0.0.1",0))
            if kind==socket.SOCK_STREAM:s.listen()
            threading.Thread(target=echo,args=(s,kind==socket.SOCK_DGRAM),daemon=True).start();sinks.append((kind,s.getsockname()[1]))
        private,public=[line.split()[-1] for line in subprocess.check_output([reference,"generate","reality-keypair"],text=True).splitlines()]
        user=str(uuid.uuid4());password=uuid.uuid4().hex
        for direction in ("native-client","native-server"):
            client,server=(native,reference) if direction=="native-client" else (reference,native)
            for proto in ("vless","hysteria2"):
                port,ready=free_port(),free_port()
                while ready==port:ready=free_port()
                sin={"type":proto,"tag":"vpn","listen":"127.0.0.1","listen_port":port}
                out={"type":proto,"tag":"vpn","server":"127.0.0.1","server_port":port}
                if proto=="vless":
                    sin.update(users=[{"uuid":user,"flow":"xtls-rprx-vision"}],tls={"enabled":True,"server_name":"localhost",
                                "reality":{"enabled":True,"private_key":private,"short_id":["ab"],"handshake":{"server":"127.0.0.1","server_port":cover.server_address[1]}}})
                    out.update(uuid=user,flow="xtls-rprx-vision",packet_encoding="xudp",tls={"enabled":True,"server_name":"localhost",
                               "reality":{"enabled":True,"public_key":public,"short_id":"ab"},"utls":{"enabled":True,"fingerprint":"firefox"}})
                else:
                    sin.update(users=[{"password":password}],tls={"enabled":True,"certificate_path":str(cert),"key_path":str(key)})
                    out.update(password=password,tls={"enabled":True,"server_name":"localhost","certificate_path":str(cert)})
                # The reference does the lab-only address translation in whichever role it plays.
                # This keeps the real origin on loopback and avoids re-capturing server egress.
                client_rule={"ip_cidr":DEST+"/32","action":"route","outbound":"vpn"}
                server_rule={"inbound":"vpn","ip_cidr":DEST+"/32" if server==reference else "127.0.0.1/32","action":"route","outbound":"direct"}
                (server_rule if server==reference else client_rule)["override_address"]="127.0.0.1"
                alias="rbox"+uuid.uuid4().hex[:8]
                server_cfg={"inbounds":[sin,{"type":"socks","tag":"ready","listen":"127.0.0.1","listen_port":ready}],
                            "outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[server_rule,{"action":"reject"}]}}
                client_cfg={"inbounds":[{"type":"tun","interface_name":alias,"address":TUN_IP+"/30","mtu":1400,"auto_route":False,"dns_mode":"disabled"}],
                            "outbounds":[out],"route":{"rules":[client_rule,{"action":"reject"}]}}
                with process(server,server_cfg,"srv",work) as sp:
                    wait_ready(lambda:listening(ready),sp)
                    with process(client,client_cfg,"client",work) as cp:
                        index=int(wait_ready(tun_index,cp))
                        powershell(f"New-NetRoute -PolicyStore ActiveStore -DestinationPrefix '{DEST}/32' -NextHop 0.0.0.0 -InterfaceIndex {index} | Out-Null")
                        for kind,port in sinks:
                            data=os.urandom(320 if kind==socket.SOCK_DGRAM else 65536)
                            with socket.socket(type=kind) as s:
                                s.settimeout(12);s.connect((DEST,port));s.sendall(data)
                                if kind==socket.SOCK_STREAM:
                                    with s.makefile("rb") as r:assert r.read(len(data))==data
                                else:assert s.recv(65535)==data
                wait_ready(lambda:snapshot()==before,seconds=25)
                print(reference.name,direction,proto,"Wintun TCP/UDP echo passed",flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("native",type=Path);p.add_argument("sing_box",type=Path)
    a=p.parse_args();run(a.native.resolve(),a.sing_box.resolve())
