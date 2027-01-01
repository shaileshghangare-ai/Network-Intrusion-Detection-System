"""Passive TCP connection-attempt metadata. No active probes."""
from collections import OrderedDict, deque
from datetime import datetime, timezone
from ipaddress import ip_address
import sqlite3
import threading
import time


class Sensor:
    def __init__(self, db=':memory:', capacity=2048):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(db, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute('''CREATE TABLE alerts (
            id INTEGER PRIMARY KEY, utc TEXT, level TEXT, rule TEXT,
            source TEXT, destination TEXT, port INTEGER, value INTEGER)''')
        self.groups = OrderedDict()
        self.capacity = capacity
        self.total = self.evicted = self.alerts = 0
        self.buckets = deque(maxlen=60)
        self.status = 'Starting'
        self.started = datetime.now(timezone.utc).isoformat(timespec='seconds')

    def observe(self, src, dst, port, now=None):
        src, dst = str(ip_address(src)), str(ip_address(dst))
        if not 1 <= port <= 65535:
            raise ValueError('Invalid destination port')
        with self.lock:
            now = time.monotonic() if now is None else now
            self.total += 1
            if not self.buckets or self.buckets[-1][0] != int(now):
                self.buckets.append([int(now), 0])
            self.buckets[-1][1] += 1
            for rule, key, limit in [('Port spread', (src,dst), 20),
                                     ('Repeated SYN', (src,dst,port), 50)]:
                if key not in self.groups:
                    if len(self.groups) >= self.capacity:
                        self.groups.popitem(last=False)
                        self.evicted += 1
                    self.groups[key] = (OrderedDict() if len(key)==2 else deque(), 0)
                q, last = self.groups[key]
                self.groups.move_to_end(key)
                spread = len(key)==2
                if spread:
                    while q and next(iter(q.values())) <= now-10:
                        q.popitem(last=False)
                else:
                    while q and q[0] <= now-10:
                        q.popleft()
                def rank(n):
                    return 3 if n>=limit else 2 if n>=limit//2 else 1 if n>=limit//4 else 0
                before = min(last, rank(len(q)))
                if spread:
                    q[port] = now
                    q.move_to_end(port)
                    if len(q)>limit:
                        q.popitem(last=False)
                else:
                    q.append(now)
                    if len(q)>limit:
                        q.popleft()
                after = rank(len(q))
                self.groups[key] = q, after
                if after > before:
                    self.alerts += 1
                    stamp = datetime.now(timezone.utc).strftime('%H:%M:%S')
                    with self.db:
                        self.db.execute('INSERT INTO alerts VALUES(?,?,?,?,?,?,?,?)',
                          (self.alerts,stamp,('','LOW','MEDIUM','HIGH')[after],rule,
                           src,dst,None if spread else port,len(q)))
                        self.db.execute('DELETE FROM alerts WHERE id<=?',(self.alerts-500,))

    def snapshot(self, now=None):
        with self.lock:
            now = int(time.monotonic() if now is None else now)
            if self.status == "Demo complete" and self.buckets:
                now = self.buckets[-1][0]
            counts = dict(self.buckets)
            rows = [dict(r) for r in self.db.execute('SELECT * FROM alerts ORDER BY id DESC')]
            return dict(total=self.total,evicted=self.evicted,alerts=self.alerts,
                        status=self.status,started=self.started,rows=rows,
                        series=[counts.get(i,0) for i in range(now-59,now+1)])


def parse_syn(packet):
    from scapy.layers.inet import IP, TCP
    from scapy.layers.inet6 import IPv6
    ip = packet.getlayer(IP) or packet.getlayer(IPv6)
    if ip is None or not isinstance(ip.payload,TCP):
        return
    tcp = ip.payload
    if int(tcp.flags) & 0x17 == 2 and tcp.dport:
        return ip.src, ip.dst, int(tcp.dport)


def demo(sensor, stop):
    sensor.status = 'Simulated traffic'
    for src,ports in [(10,[443,80]), (23,range(8000,8021)), (42,[443]*50)]:
        for i,p in enumerate(ports):
            if i%5==0 and stop.wait(0.55):
                return
            sensor.observe('192.0.2.'+str(src),'198.51.100.8',p)
    sensor.status = 'Demo complete'


def live(sensor, stop, iface):
    from scapy.all import sniff
    def receive(pkt):
        event = parse_syn(pkt)
        if event:
            sensor.observe(*event)
    sensor.status = 'Listening for TCP SYN'
    while not stop.is_set():
        sniff(iface=iface,filter='tcp',store=False,prn=receive,timeout=5)
