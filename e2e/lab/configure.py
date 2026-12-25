# Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Emit only local, isolated lab policies and Firecracker configs."""
import argparse
import json
import os
from pathlib import Path

def write(path, data):
    # Publish the completed snapshot in one rename before requesting reload.
    tmp = path.with_suffix(".next")
    with tmp.open("x", encoding="utf8") as f:
        json.dump(data,f,indent=2)
        f.write("\n")
    os.replace(tmp, path)

def build(base, mode):
    current = base / "node.json"
    generation = 1
    if current.exists():
        generation = json.loads(current.read_text())["generation"] + 1
    cfg = {
        "generation": generation, "deny": ["10.250.0.0/16"],
        "internal": ["10.77.0.2/32"],
        "ca": {"cert":str(base/"host.crt"),"key":str(base/"host.key")},
        "bindings":[]
    }
    for index, (name, domain) in enumerate([("a","alpha.test"),("b","beta.test")]):
        mac = "02:00:00:00:01:02"
        if mode == "init":
            write(base / f"firecracker-{name}.json",{
                "boot-source":{
                    "kernel_image_path":str(base/"Image"),
                    "initrd_path":str(base/"initrd.cpio"),
                    "boot_args":"console=ttyS0 reboot=k panic=1 pci=off rdinit=/init"
                },
                "drives":[],
                "entropy":{},
                "machine-config":{"vcpu_count":1,"mem_size_mib":256},
                "network-interfaces":[{"iface_id":"eth0","host_dev_name":"tap0","guest_mac":mac}],
                "vsock":{"guest_cid":int(index+3),"uds_path":str(base/("fc-"+name)/"vsock")}
            })
        tcp=[]
        if name=="a": tcp.append({"cidr":"10.77.0.2","port":6379})
        if name=="b" and mode=="grantip": tcp.append({"cidr":"10.77.0.2","port":443})
        if mode in ("dual", "remove443", "remove6379"):
            tcp = [{"cidr":"10.77.0.2", "port":p} for p in (6379, 443)
                   if name == "b" or mode != f"remove{p}"]
        cfg["bindings"].append({
            "vm":"vm-"+name,"run":"boot-"+name,
            "slot":{"netns":"ng-slot-"+name,"tap":"tap0","guest_ip":"10.250.1.2","guest_mac":mac,
                    "listen_port":15001,"dns":"10.250.1.1"},
            "rules":{"tcp":tcp,"internal_domains":[] if mode=="revoke" and name=="a" else [domain]}
        })
    write(current,cfg)
    print(generation)

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("action",choices=["init","revoke","restore","grantip","fixtures",
                                          "dual","remove443","remove6379"])
    a = parser.parse_args()
    os.umask(0o077)
    root=Path(__file__).resolve().parent
    if a.action=="fixtures":
        if (root/"node.json").exists() or (root/"lab.state").exists():
            raise SystemExit("use a fresh offline directory")
        for action, label in [("init","baseline"),("revoke","revoke"),("restore","restore"),
                              ("grantip","grantip"),("restore","final")]:
            build(root,action)
            with (root/(label+".json")).open("xb") as output:
                output.write((root/"node.json").read_bytes())
    else:
        build(root,a.action)
