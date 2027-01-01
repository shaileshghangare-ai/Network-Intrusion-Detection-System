from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import csv, io, json, secrets, threading, webbrowser, argparse
from sensor import Sensor, demo, live


def export(state):
    out = io.StringIO(newline='')
    writer = csv.writer(out)
    writer.writerow(['mode','session_start_utc','id','utc','level','rule','source','destination','port','value'])
    for row in state['rows']:
        writer.writerow([state['mode'],state['started'],*row.values()])
    return out.getvalue().encode('utf-8-sig')


def serve(sensor, mode):
    token = '/'+secrets.token_urlsafe(24)+'/'
    page = Path(__file__).with_name('index.html').read_bytes()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass
        def do_GET(self):
            if self.headers.get('Host') != '127.0.0.1:'+str(self.server.server_port):
                return self.send_error(403)
            if self.path not in (token,token+'state',token+'alerts.csv'):
                return self.send_error(404)
            if self.path==token:
                data,mime = page,'text/html'
            else:
                state = dict(sensor.snapshot(),mode=mode)
                if self.path.endswith('.csv'):
                    data,mime = export(state),'text/csv'
                else:
                    data,mime = json.dumps(state).encode(),'application/json'
            self.send_response(200)
            self.send_header('Content-Type',mime+'; charset=utf-8')
            self.send_header('Cache-Control','no-store')
            self.send_header('Referrer-Policy','no-referrer')
            self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
            if mime=='text/csv':
                self.send_header('Content-Disposition','attachment; filename="alerts.csv"')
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
