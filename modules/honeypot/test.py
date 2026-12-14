import http.client, ipaddress, os, signal, sqlite3, subprocess as sp, sys, tempfile, time, socket, threading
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
def exchange(host,path,ip='',body=None,extra_headers=None):
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=4)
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
def req(host,path,ip='',body=None,extra_headers=None):
    return exchange(host,path,ip,body,extra_headers)[0]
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
print('PASS',ctl('status'))
