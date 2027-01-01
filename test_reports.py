import unittest
from reports import pdf, export, select
from sensor import Sensor


class ReportTests(unittest.TestCase):
    def setUp(self):
        sensor = Sensor()
        for n in range(20):
            sensor.observe('2001:db8::1','2001:db8::2',n+1,0)
        self.state = dict(sensor.snapshot(),mode='DEMO')
        sensor.db.close()

    def test_selected(self):
        result = select(self.state,[[2,'Closed']])
        self.assertEqual(len(result['rows']),1)
        self.assertEqual(result['rows'][0]['review'],'Closed')

    def test_masked_csv(self):
        data = export(self.state)
        self.assertNotIn(b'2001:db8',data)
        self.assertEqual(data.count(b'v6-001'),3)

    def test_masked_pdf(self):
        data = pdf(self.state)
        self.assertTrue(data.startswith(b'%PDF-'))
        self.assertNotIn(b'2001:db8',data)
        self.assertIn(b'v6-002',data)

    def test_invalid_review(self):
        with self.assertRaises(ValueError):
            select(self.state,[[1,'=FORMULA()']])

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            select(self.state,[[1,'Closed'],[1,'Open']])

    def test_stale(self):
        with self.assertRaises(ValueError):
            select(self.state,[[999,'Open']])

    def test_pagination(self):
        state = dict(self.state,rows=self.state['rows']*9)
        self.assertIn(b'/Count 2 ',pdf(state))
