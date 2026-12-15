import gzip, http.client, ipaddress, os, signal, sqlite3, subprocess as sp, sys, tempfile, time, socket, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
os.nice(19)
root=Path(tempfile.mkdtemp(prefix="hp-test-"))
if os.getuid()==0:
    import pwd
    os.chown(root,pwd.getpwnam('nobody').pw_uid,-1)
obj=Path(sys.argv[1]).resolve()/"objs"
os.environ.update(HP_TABLE=str(root/'table'),HP_DB=str(root/'db'),HP_CAP='3')
def ctl(*args):
    return sp.check_output([obj/'honeypotctl',*args],text=True).strip()
ctl('init')
if os.getuid()==0:os.chown(root/'table',pwd.getpwnam('nobody').pw_uid,-1)
ctl('allow','192.0.2.99')
ctl('ban','192.0.2.98')
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0))
    port=sock.getsockname()[1]
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0))
    proxy_protocol_port=sock.getsockname()[1]

class EchoHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length=int(self.headers.get('Content-Length','0'))
        data=self.rfile.read(length)
        self.send_response(200)
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self,*args):
        pass

upstream=ThreadingHTTPServer(('127.0.0.1',0),EchoHandler)
upstream.daemon_threads=True
upstream_thread=threading.Thread(target=upstream.serve_forever,daemon=True)
upstream_thread.start()
upstream_port=upstream.server_address[1]
(root/'logs').mkdir()
(root/'index.html').write_text("normal")
listen=f'listen 127.0.0.1:{port};'
(root/'nginx.conf').write_text(f"""
load_module {obj}/ngx_http_honeypot_module.so;
worker_processes 2;
daemon off;
error_log stderr crit;

events {{}}
http {{
 access_log off;
 honeypot_table {root}/table;
 root {root};
 client_max_body_size 12m;
 map $remote_addr $is_proxy {{ default 0; 127.0.0.1 1; }}
 server {{ {listen} server_name direct; honeypot extreme; }}
 server {{ {listen} server_name edge; honeypot extreme;
 honeypot_trusted_proxy 127.0.0.1/32;
 honeypot_proxy $is_proxy; honeypot_client_ip $http_x_test_ip;
 }}
 server {{ {listen} server_name real; honeypot strong;
 set_real_ip_from 127.0.0.1; real_ip_header X-Test-IP;
 honeypot_trusted_proxy 127.0.0.1/32;
 }}
 server {{ {listen} server_name late; honeypot extreme;
 set $proxy_mode 1; set $visitor $http_x_test_ip;
 honeypot_proxy $proxy_mode; honeypot_client_ip $visitor; honeypot_after_rewrite on;
 }}
 server {{ {listen} server_name other; honeypot off;
 honeypot_proxy on; honeypot_client_ip $http_x_test_ip;
 }}
 server {{ {listen} server_name badflag; honeypot extreme;
 honeypot_trusted_proxy 127.0.0.1/32;
 honeypot_proxy $http_x_proxy; honeypot_client_ip $http_x_test_ip;
 }}
 server {{ {listen} server_name spoof; honeypot extreme;
 honeypot_trusted_proxy 127.0.0.2/32;
 honeypot_proxy on; honeypot_client_ip $http_x_test_ip;
 }}
 server {{ {listen} server_name decoy; honeypot standard; honeypot_profile php;
 honeypot_trusted_proxy 127.0.0.1/32;
 honeypot_proxy on; honeypot_client_ip $http_x_test_ip;
 }}
 server {{ {listen} server_name upload; honeypot off;
 location = /echo {{ proxy_pass http://127.0.0.1:{upstream_port}; }}
 }}
}}
""")
def exchange(host,path,ip='',body=None,extra_headers=None,source=None):
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=4,source_address=(source,0) if source else None)
    try:
        headers={'Host':host,'X-Test-IP':ip,'X-Forwarded-For':ip}
        if extra_headers:headers.update(extra_headers)
        conn.request('GET' if body is None else 'POST',path,body=body,headers=headers)
        r=conn.getresponse()
        response_headers={k.lower():v for k,v in r.getheaders()}
        response_body=r.read()
        if r.status==403:assert 'no-store' in response_headers.get('cache-control','')
        if host=='edge' and r.status==200:assert 'ThinkPHP' in response_headers.get('x-powered-by','')
        return r.status,response_headers,response_body
    except http.client.RemoteDisconnected:return 444,{},b''
    finally:conn.close()
def req(host,path,ip='',body=None,extra_headers=None,source=None):
    return exchange(host,path,ip,body,extra_headers,source)[0]
proc=sp.Popen([obj/'nginx','-p',str(root),'-c','nginx.conf'])
try:
    for _ in range(100):
        try:
            if req('edge','/index.html','192.0.2.1')==200:break
        except ConnectionRefusedError:time.sleep(.02)
    else:raise RuntimeError('nginx startup')
    payload=bytes(range(256))*(8*1024*1024//256)
    upload_status,_,echoed=exchange('upload','/echo',body=payload)
    assert upload_status==200 and echoed==payload,(upload_status,len(echoed))
    for v in ('','invalid','192.0.2.1, 192.0.2.2','127.0.0.1','192.0.2.99'):
        assert req('edge','/missing.php',v)==404,v
    assert req('badflag','/test.php','192.0.2.21',extra_headers={'X-Proxy':'maybe'})==404
    assert ctl('check','192.0.2.21')=='0'
    assert req('spoof','/test.php','192.0.2.22')==404
    assert ctl('check','192.0.2.22')=='0'
    for host,path,addr in [('edge','/test.PHP/a','192.0.2.1'),('late','/test.php','2001:db8::2'),('real','/.env','192.0.2.3')]:
        result=req(host,path,addr)
        assert result==403,(host,result,ctl('list'))
        assert ctl('check',addr)=='1'
        assert req('other','/index.html',addr)==403
    assert req('direct','/test.php','192.0.2.11')==444
    assert ctl('check','127.0.0.1')=='9'
    assert ctl('check','192.0.2.11')=='0'
    assert ctl('check','192.0.2.98')=='2'
    assert ctl('check','192.0.2.99')=='4'
    assert ctl('check','192.0.2.1')=='0'
    ctl('unban','127.0.0.1')
    assert req('direct','/index.html')==200
    for expected in ('17','25'):
        with socket.create_connection(('127.0.0.1',port),timeout=3) as s:
            s.sendall(b'B(AD / HTTP/1.1\r\nHost: direct\r\n\r\n')
            assert b'400' in s.recv(512)
        for _ in range(50):
            if ctl('check','127.0.0.1')==expected:break
            time.sleep(.01)
        else:raise AssertionError(ctl('list'))
    ctl('unban','127.0.0.1')
    status,headers,body=exchange('decoy','/.env','192.0.2.40')
    assert status==200,(status,headers)
    assert headers.get('cache-control')=='no-store',headers
    assert headers.get('x-powered-by')=='PHP/5.6.40',headers
    status_path=next((line.split('=',1)[1] for line in body.decode().splitlines() if line.startswith('APP_STATUS_PATH=')),None)
    assert status_path and status_path.startswith('/') and len(status_path)==33,body
    assert req('decoy',status_path,'192.0.2.40')==403
    assert ctl('check','192.0.2.40')=='1'
finally:
    if proc.poll() is None:proc.send_signal(signal.SIGQUIT)
    proc.wait(timeout=5)
    upstream.shutdown()
    upstream.server_close()
ctl('init')
os.environ['HP_TABLE']=str(root/'restored')
ctl('init')
assert ctl('check','192.0.2.3')=='1'
assert ctl('check','192.0.2.99')=='4'
with sqlite3.connect(os.environ['HP_DB']) as conn:
    conn.execute('INSERT INTO bans VALUES (?,?,?,?,?)',(8000,ipaddress.IPv6Address('::ffff:192.0.2.45').packed,9,0,0))
os.environ['HP_PROTECT']='192.0.2.1/32,2001:db8::/64'
preview=sp.check_output([obj/'honeypot-fw'],text=True)
assert '192.0.2.45' in preview and '192.0.2.3' not in preview
if os.getuid()==0:
    sp.run(['unshare','--net',obj/'honeypot-fw','--apply'],check=True)
    if Path('/usr/sbin/ipset').is_file():
        sp.run(['unshare','--net',obj/'honeypot-fw','--iptables','--apply'],check=True)

service_dir=Path(tempfile.mkdtemp(prefix='hp-serve-',dir=root))
backup_dir=Path(tempfile.mkdtemp(prefix='hp-backup-',dir=root))
service_env=os.environ.copy()
service_env.update(HP_TABLE=str(service_dir/'table'),HP_DB=str(service_dir/'db'),HP_CAP='8')
sp.run([obj/'honeypotctl','init'],env=service_env,check=True)
notify_path=service_dir/'notify.sock'
with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as notify:
    notify.bind(str(notify_path))
    notify.settimeout(5)
    service_env['NOTIFY_SOCKET']=str(notify_path)
    service=sp.Popen([obj/'honeypotctl','serve'],env=service_env)
    try:
        assert notify.recv(128)==b'READY=1'
        competing=sp.run([obj/'honeypotctl','serve'],env=service_env,capture_output=True,text=True,timeout=5)
        assert competing.returncode!=0,(competing.returncode,competing.stderr)
        sp.run([obj/'honeypotctl','ban','198.51.100.77'],env=service_env,check=True)
    finally:
        if service.poll() is None:service.send_signal(signal.SIGTERM)
        service_status=service.wait(timeout=5)
        assert service_status==0,service_status
backup_dest=backup_dir/'bans.backup'
assert not backup_dest.exists()
sp.run([obj/'honeypotctl','backup',str(backup_dest)],env=service_env,check=True)
assert backup_dest.is_file()
expected_ip=ipaddress.IPv6Address('::ffff:198.51.100.77').packed
with sqlite3.connect(backup_dest) as conn:
    backup_row=conn.execute('SELECT flags FROM bans WHERE addr=?',(expected_ip,)).fetchone()
assert backup_row and backup_row[0]>0,backup_row

defense_root=Path(tempfile.mkdtemp(prefix='hp-defense-'))
if os.getuid()==0:
    import pwd
    os.chown(defense_root,pwd.getpwnam('nobody').pw_uid,-1)
os.environ.update(HP_TABLE=str(defense_root/'table'),HP_DB=str(defense_root/'db'),HP_CAP='16')
ctl('init')
if os.getuid()==0:os.chown(defense_root/'table',pwd.getpwnam('nobody').pw_uid,-1)
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0))
    port=sock.getsockname()[1]
(defense_root/'logs').mkdir()
(defense_root/'index.html').write_text('normal')
listen=f'listen 127.0.0.1:{port};'
(defense_root/'nginx.conf').write_text(f"""
load_module {obj}/ngx_http_honeypot_module.so;
worker_processes 1;
daemon off;
error_log stderr crit;

events {{}}
http {{
 access_log off;
 honeypot_table {defense_root}/table;
 honeypot_active_defense_size 3m;
 honeypot_active_defense_gzip_budget 3m;
 honeypot_active_defense_zstd_budget 36m;
 honeypot_active_defense_br_budget 64m;
 honeypot_response active_defense;
 root {defense_root};
 gzip on;
 gzip_vary on;
 ssi on;
 map $remote_addr $is_proxy {{ default 0; 127.0.0.1 1; }}
 server {{ {listen} server_name shield; honeypot extreme; }}
 server {{ listen 127.0.0.1:{proxy_protocol_port} proxy_protocol; server_name shieldpp; honeypot extreme; }}
 server {{ {listen} server_name shieldreal; honeypot extreme;
  set_real_ip_from 127.0.0.1; real_ip_header X-Test-IP;
 }}
 server {{ {listen} server_name shieldcdn; honeypot extreme;
  honeypot_trusted_proxy 127.0.0.1/32;
  honeypot_proxy $is_proxy; honeypot_client_ip $http_x_test_ip;
 }}
 server {{ {listen} server_name shielddecoy; honeypot standard; }}
 server {{ {listen} server_name plain; honeypot extreme; honeypot_response default; }}
}}
""")
def decompress_active_defense(encoding,body):
    if encoding=='gzip':
        assert body[:2]==b'\x1f\x8b',body[:10]
        return gzip.decompress(body)
    if encoding=='zstd':
        assert body[:4]==b'\x28\xb5\x2f\xfd',body[:10]
        return sp.run(['zstd','-d','-c'],input=body,stdout=sp.PIPE,stderr=sp.PIPE,check=True).stdout
    assert encoding=='br',encoding
    return sp.run(['brotli','-d','-c'],input=body,stdout=sp.PIPE,stderr=sp.PIPE,check=True).stdout
def assert_active_defense(result,encoding='gzip',size=3*1024*1024):
    status,headers,body=result
    assert status==200,(status,headers)
    assert headers.get('content-encoding')==encoding,headers
    assert headers.get('content-type','').startswith('text/html'),headers
    assert 'no-store' in headers.get('cache-control',''),headers
    assert int(headers['content-length'])==len(body),(headers.get('content-length'),len(body))
    assert decompress_active_defense(encoding,body)==b'\xff'*size
def assert_active_defense_closes(host,path,source):
    with socket.create_connection(('127.0.0.1',port),timeout=4,source_address=(source,0)) as s:
        s.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n'.encode())
        data=b''
        while b'\r\n\r\n' not in data:
            chunk=s.recv(65536)
            assert chunk,'missing response'
            data+=chunk
        head,data=data.split(b'\r\n\r\n',1)
        lines=head.split(b'\r\n')
        assert lines[0]==b'HTTP/1.1 200 OK',lines[0]
        headers={}
        for line in lines[1:]:
            key,value=line.split(b':',1)
            headers[key.strip().lower()]=value.strip()
        assert headers.get(b'connection',b'').lower()==b'close',headers
        assert headers.get(b'content-encoding')==b'gzip',headers
        size=int(headers[b'content-length'])
        while len(data)<size:
            chunk=s.recv(65536)
            assert chunk,'short response'
            data+=chunk
        assert gzip.decompress(data)==b'\xff'*(3*1024*1024)
        assert s.recv(1)==b''
def proxy_protocol_active_defense(host,claimed_ip,source):
    with socket.create_connection(('127.0.0.1',proxy_protocol_port),timeout=4,source_address=(source,0)) as s:
        s.settimeout(4)
        s.sendall(f'PROXY TCP4 {claimed_ip} 127.0.0.1 54321 {proxy_protocol_port}\r\nGET /probe.php HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode())
        response=http.client.HTTPResponse(s)
        response.begin()
        headers={k.lower():v for k,v in response.getheaders()}
        return response.status,headers,response.read()

defense_proc=sp.Popen([obj/'nginx','-p',str(defense_root),'-c','nginx.conf'])
try:
    for _ in range(100):
        try:
            if exchange('shield','/index.html',source='127.0.0.9')[0]==200:break
        except ConnectionRefusedError:time.sleep(.02)
    else:raise RuntimeError('defense nginx startup')
    assert_active_defense(proxy_protocol_active_defense('shieldpp','198.51.100.55','127.0.0.5'))
    assert ctl('check','127.0.0.5')=='9'
    assert ctl('check','198.51.100.55')=='0'
    status,headers,body=exchange('shieldreal','/probe.php','198.51.100.56')
    assert status==403 and body==b'',(status,headers,body)
    assert 'content-encoding' not in headers,headers
    assert ctl('check','198.51.100.56')=='1'
    assert_active_defense(exchange('shield','/probe.php','198.51.100.11',source='127.0.0.2'))
    assert ctl('check','127.0.0.2')=='9'
    assert ctl('check','198.51.100.11')=='0'
    assert_active_defense(exchange('shield','/index.html',source='127.0.0.2'))
    assert_active_defense_closes('shield','/index.html','127.0.0.2')
    assert_active_defense(exchange('shield','/index.html',source='127.0.0.2',extra_headers={'Accept-Encoding':'gzip'}))
    gzip_result=exchange('shield','/index.html',source='127.0.0.2',extra_headers={'Accept-Encoding':'gzip'})
    zstd_result=exchange('shield','/index.html',source='127.0.0.2',extra_headers={'Accept-Encoding':'zstd'})
    br_result=exchange('shield','/index.html',source='127.0.0.2',extra_headers={'Accept-Encoding':'br'})
    assert_active_defense(gzip_result,'gzip',3*1024*1024)
    assert_active_defense(zstd_result,'zstd',36*1024*1024)
    assert_active_defense(br_result,'br',64*1024*1024)
    assert len(zstd_result[2])<len(gzip_result[2]),(len(zstd_result[2]),len(gzip_result[2]))
    assert len(br_result[2])<len(zstd_result[2]),(len(br_result[2]),len(zstd_result[2]))
    assert_active_defense(exchange('shield','/index.html',source='127.0.0.2',extra_headers={'Accept-Encoding':'gzip, zstd, br'}),'br',64*1024*1024)
    assert_active_defense(exchange('shield','/index.html',source='127.0.0.2',extra_headers={'Accept-Encoding':'br;q=0, zstd;q=0.5, gzip;q=1'}),'gzip')
    assert_active_defense(exchange('shield','/index.html',source='127.0.0.2',extra_headers={'Accept-Encoding':'identity'}),'gzip')
    assert_active_defense(exchange('shield','/index.html',source='127.0.0.2',extra_headers={'If-Unmodified-Since':'Wed, 21 Oct 2015 07:28:00 GMT'}))
    assert_active_defense(exchange('shield','/index.html',source='127.0.0.2',extra_headers={'If-None-Match':'*'}))
    status,headers,body=exchange('shieldcdn','/probe.php','198.51.100.12')
    assert status==403 and body==b'',(status,headers,body)
    assert 'no-store' in headers.get('cache-control',''),headers
    assert 'content-encoding' not in headers,headers
    assert ctl('check','198.51.100.12')=='1'
    status,headers,body=exchange('shieldcdn','/index.html','198.51.100.12')
    assert status==403 and body==b'' and 'content-encoding' not in headers,(status,headers)
    status,headers,body=exchange('shielddecoy','/.env',source='127.0.0.3')
    assert status==200 and headers.get('content-encoding') is None,headers
    assert b'APP_ENV=production' in body,body
    status_path=next((line.split('=',1)[1] for line in body.decode().splitlines() if line.startswith('APP_STATUS_PATH=')),None)
    assert status_path and status_path.startswith('/') and len(status_path)==33,body
    assert_active_defense(exchange('shielddecoy',status_path,source='127.0.0.3'))
    assert ctl('check','127.0.0.3')=='9'
    assert exchange('plain','/probe.php',source='127.0.0.4')[0]==444
    assert ctl('check','127.0.0.4')=='9'
finally:
    if defense_proc.poll() is None:defense_proc.send_signal(signal.SIGQUIT)
    defense_proc.wait(timeout=5)
bad_configs=(('honeypot_response invalid;','bad-response.conf'),
             ('honeypot_active_defense_size 3k;','bad-size.conf'),
             ('honeypot_active_defense_zstd_budget 3k;','bad-zstd-budget.conf'),
             ('honeypot_active_defense_br_budget 3k;','bad-br-budget.conf'))
for directive,name in bad_configs:
    (defense_root/name).write_text(f"""
load_module {obj}/ngx_http_honeypot_module.so;
events {{}}
http {{
 honeypot_table {defense_root}/table;
 {directive}
 server {{ listen 127.0.0.1:{port}; }}
}}
""")
    assert sp.run([obj/'nginx','-p',str(defense_root),'-c',name,'-t'],stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode!=0,directive

unban_root=Path(tempfile.mkdtemp(prefix='hp-unban-all-'))
if os.getuid()==0:
    os.chown(unban_root,pwd.getpwnam('nobody').pw_uid,-1)
os.environ.update(HP_TABLE=str(unban_root/'table'),HP_DB=str(unban_root/'db'),HP_CAP='512')
ctl('init')
if os.getuid()==0:os.chown(unban_root/'table',pwd.getpwnam('nobody').pw_uid,-1)
manual_ip='192.0.2.250'
white_ip='192.0.2.251'
ctl('ban',manual_ip)
ctl('allow',white_ip)
auto_ips=[str(ipaddress.IPv4Address(0xc6120001+i)) for i in range(512)]
def unban_entries():
    entries={}
    for line in ctl('list','--raw').splitlines():
        addr,fields=line.split(' flags=',1)
        entries[addr]=int(fields.split()[0])
    return entries
with socket.socket() as sock:
    sock.bind(('127.0.0.1',0))
    port=sock.getsockname()[1]
listen=f'listen 127.0.0.1:{port};'
(unban_root/'logs').mkdir()
(unban_root/'index.html').write_text('normal')
(unban_root/'nginx.conf').write_text(f"""
load_module {obj}/ngx_http_honeypot_module.so;
worker_processes 1;
daemon off;
error_log stderr crit;

events {{}}
http {{
 access_log off;
 honeypot_table {unban_root}/table;
 root {unban_root};
 map $remote_addr $is_proxy {{ default 0; 127.0.0.1 1; }}
 server {{ {listen} server_name unban; honeypot extreme;
  honeypot_trusted_proxy 127.0.0.1/32;
  honeypot_proxy $is_proxy; honeypot_client_ip $http_x_test_ip;
 }}
}}
""")
unban_proc=sp.Popen([obj/'nginx','-p',str(unban_root),'-c','nginx.conf'])
try:
    for _ in range(100):
        try:
            if req('unban','/index.html')==200:break
        except ConnectionRefusedError:time.sleep(.02)
    else:raise RuntimeError('unban-all nginx startup')
    for addr in auto_ips:
        status=req('unban','/test.PHP/a',addr)
        assert status==403,(addr,status)
    assert ctl('status','--raw').startswith('automatic=512 capacity=512 '),ctl('status','--raw')
    before=unban_entries()
    assert len(before)==514,len(before)
    assert all(before.get(addr)==1 for addr in auto_ips)
    assert before.get(manual_ip)==2,before.get(manual_ip)
    assert before.get(white_ip)==4,before.get(white_ip)
    assert ctl('unban-all')=='removed=513'
    assert ctl('status','--raw').startswith('automatic=0 capacity=512 '),ctl('status','--raw')
    assert unban_entries()=={white_ip:4}
    assert ctl('unban-all')=='removed=0'
    assert unban_entries()=={white_ip:4}
    assert ctl('check',auto_ips[0])=='0'
    assert ctl('check',manual_ip)=='0'
    assert ctl('check',white_ip)=='4'
    assert req('unban','/test.PHP/a',auto_ips[0])==403
    after=unban_entries()
    assert after=={white_ip:4,auto_ips[0]:1},after
finally:
    if unban_proc.poll() is None:unban_proc.send_signal(signal.SIGQUIT)
    unban_proc.wait(timeout=5)
print('PASS',ctl('status'))
