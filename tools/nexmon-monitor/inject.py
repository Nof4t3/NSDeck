#!/usr/bin/env python3
# Injecte en continu des probe-req (SA=de:ad:be:ef:ca:fe) pendant DURATION secondes
import struct, base64, subprocess, time, sys

IFACE="wlp1s0"
SA=bytes.fromhex("deadbeefcafe")
BC=b"\xff"*6
BBOX=bytes.fromhex("c03c049177f0")
DUR=int(sys.argv[1]) if len(sys.argv)>1 else 60

def rt(rate=0x02): return struct.pack("<BBHI",0,0,9,0x00000004)+bytes([rate])
def preq(da,bssid,ssid=b""):
    return (b"\x40\x00\x00\x00"+da+SA+bssid+b"\x00\x00"
            +b"\x00"+bytes([len(ssid)])+ssid+b"\x01\x04\x02\x04\x0b\x16")
def rec(fr,typ=1): return struct.pack("<HBB",4+len(fr),0,typ)+fr+b"\x00\x00\x00\x00"

bufs=[rec(rt()+preq(BC,BC)), rec(rt()+preq(BBOX,BBOX,b"Bbox-986D61A4"))]
b64=[base64.b64encode(b).decode() for b in bufs]
lens=[len(b) for b in bufs]

print(f"Injection en continu {DUR}s (SA de:ad:be:ef:ca:fe, canal 1)...", flush=True)
t0=time.time(); n=0
while time.time()-t0 < DUR:
    for i in range(2):
        subprocess.run(["nexutil","-I",IFACE,"-s408","-l",str(lens[i]),"-b","-v",b64[i]],
                       capture_output=True); n+=1
    time.sleep(0.05)
print(f"Termine: {n} trames injectees en {int(time.time()-t0)}s", flush=True)
