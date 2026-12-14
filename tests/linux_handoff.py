"""sudo unshare --net python3 tests/linux_handoff.py target/release/examples/inherited_tun SING_BOX"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import pwd
import shutil
import socket
import struct
import subprocess as sp
import tempfile
import threading
from linux_tun import echo, run, wait_for


def main(example, ref):
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net") or socket.if_nameindex()!=[(1,"lo")]:
        raise RuntimeError("fresh network namespace required")
    sp.run(["ip","link","set","lo","up"],check=True)
    identity=pwd.getpwnam("nobody")
    with tempfile.TemporaryDirectory() as directory, socket.socket() as dest:
        work=Path(directory);work.chmod(0o755)
        child_bin=work/"consumer";shutil.copy2(example,child_bin);child_bin.chmod(0o755)
        dest.bind(("127.0.0.1",0));dest.listen()
        threading.Thread(target=echo,args=(dest,False),daemon=True).start()
        user="11111111-2222-4333-8444-555555555555"
        server={"inbounds":[{"type":"vless","listen":"127.0.0.1","listen_port":20186,"users":[{"uuid":user}]}],"outbounds":[{"type":"direct","tag":"local"}],
                "route":{"rules":[{"ip_cidr":"198.51.100.40","action":"route","outbound":"local","override_address":"127.0.0.1"}]}}
        config={"inbounds":[{"type":"tun","tag":"from-helper","interface_name":"handtest","mtu":1400,"address":"192.0.2.1/30"}],
                "outbounds":[{"type":"vless","server":"127.0.0.1","server_port":20186,"uuid":user,"network":"tcp"}]}
        path=work/"child.json";path.write_text(json.dumps(config));path.chmod(0o644)
        with run(ref,work,"server",server), open("/dev/net/tun","r+b",buffering=0) as tun:
            def peer_ready():
                with socket.socket() as check:
                    check.settimeout(.1)
                    return check.connect_ex(("127.0.0.1",20186))==0
            wait_for(peer_ready)
            fcntl.ioctl(tun.fileno(),0x400454ca,struct.pack("16sH",b"handtest",0x1001))
            sp.run(["ip","addr","add","192.0.2.1/30","dev","handtest"],check=True)
            sp.run(["ip","link","set","handtest","mtu","1400","up"],check=True)
            sp.run(["ip","route","add","198.51.100.40/32","dev","handtest"],check=True)
            with sp.Popen([child_bin,str(tun.fileno()),"from-helper",path],user=identity.pw_uid,group=identity.pw_gid,extra_groups=(),
                          pass_fds=(tun.fileno(),),cwd=work,stdout=sp.PIPE,text=True) as proc:
                try:
                    import select
                    assert select.select([proc.stdout],[],[],8)[0] and proc.stdout.readline().strip()=="ready handtest"
                    status=Path(f"/proc/{proc.pid}/status").read_text()
                    assert int(status.split("CapEff:")[1].split()[0],16)==0
                    with socket.create_connection(("198.51.100.40",dest.getsockname()[1]),timeout=4) as c:
                        c.sendall(b"rootless");assert c.makefile("rb").read(8)==b"rootless"
                finally:
                    proc.terminate();proc.wait(timeout=8)
        wait_for(lambda:socket.if_nameindex()==[(1,"lo")])
    print("Preconfigured Linux TUN passed to unprivileged process; actual payload and cleanup passed")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("example",type=Path);p.add_argument("sing_box",type=Path)
    a=p.parse_args();main(a.example.resolve(),a.sing_box.resolve())
