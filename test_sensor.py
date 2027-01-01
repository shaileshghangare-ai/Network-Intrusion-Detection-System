import unittest
from app import export
from sensor import Sensor,parse_syn

class Tests(unittest.TestCase):
    def setUp(self):
        self.s=Sensor()
        self.addCleanup(self.s.db.close)
    def add(self,p=443,t=1):
        self.s.observe('192.0.2.1','198.51.100.2',p,t)
    def test_idle(self):
        self.assertEqual(self.s.snapshot()['rows'],[])
    def test_port_spread(self):
        for p in range(1,21): self.add(p)
        self.assertEqual([r['level'] for r in self.s.snapshot()['rows']],['HIGH','MEDIUM','LOW'])
    def test_retry(self):
        for _ in range(50): self.add()
        self.assertEqual([r['value'] for r in self.s.snapshot()['rows']],[50,25,12])
    def test_expire(self):
        for i in range(1,5): self.add(i)
        self.add(5,11)
        self.assertEqual(self.s.alerts,0)
    def test_rearm(self):
        for t in [0,12]:
            for i in range(1,6): self.add(i,t)
        self.assertEqual(self.s.alerts,2)
    def test_separate(self):
        for i in range(1,10): self.s.observe('::1','::'+str(i),i,0)
        self.assertEqual(self.s.alerts,0)
    def test_invalid(self):
        with self.assertRaises(ValueError): self.add(0)
    def test_volume(self):
        self.add()
        self.assertEqual(sum(self.s.snapshot(61)['series']),0)
    def test_capacity(self):
        self.s.capacity=5
        for i in range(1,10): self.add(i)
        self.assertEqual(len(self.s.groups),5)
        self.assertGreater(self.s.evicted,0)
    def test_csv(self):
        for i in range(1,6): self.add(i)
        self.assertIn(b'LOW,Port spread',export(dict(self.s.snapshot(),mode='DEMO')))
    def test_history(self):
        for i in range(501):
            for j in range(1,6): self.add(j,i*11)
        self.assertEqual(len(self.s.snapshot()['rows']),500)
    def test_packets(self):
        try:
            from scapy.layers.inet import IP,TCP,UDP
            from scapy.layers.inet6 import IPv6
        except ImportError:
            self.skipTest('Optional Scapy not installed')
        for ip in [IP(src='192.0.2.1',dst='192.0.2.2'),IPv6(src='::1',dst='::2')]:
            self.assertEqual(parse_syn(ip/TCP(flags='S',dport=443)),(ip.src,ip.dst,443))
            for flags in ['SA','R','A','F','PA']:
                self.assertIsNone(parse_syn(ip/TCP(flags=flags)))
            self.assertIsNone(parse_syn(ip/UDP()))
    def test_http(self):
        from app import serve
        import threading,urllib.request,urllib.error,json
        srv,url=serve(self.s,'DEMO')
        t=threading.Thread(target=srv.serve_forever,daemon=True)
        t.start()
        try:
            client=urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with client.open(url+'state',timeout=3) as resp:
                self.assertEqual(json.load(resp)['mode'],'DEMO')
            with self.assertRaises(urllib.error.HTTPError) as err:
                client.open(url+'bad',timeout=3)
            self.assertEqual(err.exception.code,404)
        finally:
            srv.shutdown()
            srv.server_close()
