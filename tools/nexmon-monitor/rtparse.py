import sys, struct
f=open(sys.argv[1],'rb'); d=f.read(); f.close()
our=bytes.fromhex("deadbeefcafe")
off=24  # global header
preq=presp=presp_us=ourseen=0
while off+16<=len(d):
    ts,tu,incl,orig=struct.unpack("<IIII", d[off:off+16]); off+=16
    pkt=d[off:off+incl]; off+=incl
    if len(pkt)<16: continue
    fc=pkt[0]
    da=pkt[4:10]; sa=pkt[10:16]
    if fc==0x40:
        preq+=1
        if sa==our: ourseen+=1
    elif fc==0x50:
        presp+=1
        if da==our: presp_us+=1
print(f"probe-requests captées: {preq} (dont les nôtres SA=de:ad:be:ef:ca:fe: {ourseen})")
print(f"probe-responses captées: {presp} (dont adressées à NOTRE MAC: {presp_us})")
