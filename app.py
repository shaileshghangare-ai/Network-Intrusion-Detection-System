from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json, secrets, threading, webbrowser, argparse
from sensor import Sensor, demo, live


from reports import export, pdf, select


def serve(sensor, mode):
    token = '/'+secrets.token_urlsafe(24)+'/'
    page = Path(__file__).with_name('index.html').read_bytes()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def do_POST(self):
            host = '127.0.0.1:'+str(self.server.server_port)
            if self.headers.get('Host')!=host or self.headers.get('Origin')!='http://'+host:
                return self.send_error(403)
            if self.path not in (token+'report.csv',token+'report.pdf'):
                return self.send_error(404)
            try:
                n = int(self.headers.get('Content-Length','0'))
                if not 0<n<=32000 or self.headers.get_content_type()!='application/json':
                    raise ValueError
                state = select(dict(sensor.snapshot(),mode=mode),json.loads(self.rfile.read(n)))
            except (ValueError,RecursionError):
                return self.send_error(400)
            fmt = self.path[-3:]
            data = pdf(state) if fmt=='pdf' else export(state)
            self.send_response(200)
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Type','application/pdf' if fmt=='pdf' else 'text/csv; charset=utf-8')
            self.send_header('Content-Disposition',f'attachment; filename="NIDS-masked.{fmt}"')
            self.send_header('Content-Length',str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        def do_GET(self):
            if self.headers.get('Host') != '127.0.0.1:'+str(self.server.server_port):
                return self.send_error(403)
            if self.path not in (token,token+'state'):
                return self.send_error(404)
            if self.path==token:
                data,mime = page,'text/html'
            else:
                state = dict(sensor.snapshot(),mode=mode)
                data,mime = json.dumps(state).encode(),'application/json'
            self.send_response(200)
            self.send_header('Content-Type',mime+'; charset=utf-8')
            self.send_header('Cache-Control','no-store')
            self.send_header('Referrer-Policy','no-referrer')
            self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
            self.send_header('Content-Length',str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    server = ThreadingHTTPServer(('127.0.0.1',0),Handler)
    return server,'http://127.0.0.1:'+str(server.server_port)+token


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--live',action='store_true')
    args=parser.parse_args()
    iface=None
    if args.live:
        try:
            from scapy.all import conf
        except ImportError:
            raise SystemExit('Scapy missing. See README.md for optional live setup.')
        interfaces=list(conf.ifaces.values())
        for n,dev in enumerate(interfaces,1):
            print(n,dev.description)
        choice=input('Select authorized adapter number or Enter to cancel: ')
        if not choice.isdecimal() or not 1<=int(choice)<=len(interfaces):
            return
        iface=interfaces[int(choice)-1]
        if input('Type YES only if authorized to monitor this adapter: ')!='YES':
            return
    sensor=Sensor()
    stop=threading.Event()
    def run():
        try:
            if args.live:
                live(sensor,stop,iface)
            else:
                demo(sensor,stop)
        except Exception as e:
            sensor.status='Sensor stopped: check terminal'
            print('Sensor stopped:',e)
    server,url=serve(sensor,'LIVE' if args.live else 'DEMO')
    print('Private dashboard:',url,flush=True)
    print('Ctrl+C stops monitoring and clears session history.')
    worker=threading.Thread(target=run,daemon=True)
    worker.start()
    try:
        webbrowser.open(url)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.server_close()
        worker.join(6)


if __name__=='__main__':
    main()
