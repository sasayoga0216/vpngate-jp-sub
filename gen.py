import urllib.request, csv, io, base64, re
url='https://www.vpngate.net/api/iphone/'
data=urllib.request.urlopen(url,timeout=30).read().decode('utf-8','ignore')
rows=[]
for line in data.splitlines():
    if line.startswith('#') or line.startswith('*') or not line.strip(): continue
    parts=line.split(',')
    if len(parts)<15: continue
    # HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64
    if parts[6]!='JP': continue
    try: speed=int(parts[4])
    except: continue
    rows.append((speed,parts))
rows.sort(reverse=True)
out=['proxies:']
names=[]
for i,(speed,p) in enumerate(rows[:6],1):
    ovpn=base64.b64decode(p[14]).decode('utf-8','ignore')
    remote=re.search(r'^remote\s+(\S+)\s+(\d+)',ovpn,re.M)
    proto=re.search(r'^proto\s+(\S+)',ovpn,re.M)
    if not remote: continue
    name=f'JP-home-{i}'
    names.append(name)
    out.append(f'  - name: "{name}"')
    out.append('    type: openvpn')
    out.append(f'    server: {remote.group(1)}')
    out.append(f'    port: {remote.group(2)}')
    out.append(f'    proto: {proto.group(1) if proto else "udp"}')
    out.append('    dev: tun')
    for tag in ['ca','cert','key']:
        m=re.search(rf'<{tag}>(.*?)</{tag}>',ovpn,re.S)
        if m:
            out.append(f'    {tag}: |')
            for line in m.group(1).strip().splitlines():
                out.append('      '+line.strip())
out.append('proxy-groups:')
out.append('  - name: "日本家宽自动选优"')
out.append('    type: url-test')
out.append('    proxies: ['+','.join(f'"{n}"' for n in names)+']')
out.append('    url: http://www.gstatic.com/generate_204')
out.append('    interval: 300')
out.append('rules:')
out.append('  - MATCH,日本家宽自动选优')
open('sub.yaml','w').write('\n'.join(out)+'\n')
print(names)
