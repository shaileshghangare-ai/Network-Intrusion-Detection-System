"""Offline report writers. Never include IPs, user notes or the dashboard URL."""
import csv
import io

COLUMNS = ['mode','session_start_utc','id','utc','level','rule','source','destination','port','value','review']
STATES = ('Open','Reviewing','Closed')


def select(state, selection):
    if not isinstance(selection, list) or len(selection)>500:
        raise ValueError
    wanted = {}
    for pair in selection:
        if not isinstance(pair,list) or len(pair)!=2:
            raise ValueError
        key, review = pair
        if type(key)!=int or key in wanted or review not in STATES:
            raise ValueError
        wanted[key] = review
    rows = [dict(r,review=wanted[r['id']]) for r in state['rows'] if r['id'] in wanted]
    if len(rows)!=len(wanted):
        raise ValueError
    return dict(state,rows=rows)


def masked_rows(state):
    aliases = {}
    def label(address):
        kind = 'v6' if ':' in address else 'v4'
        return aliases.setdefault(address, f'{kind}-{len(aliases)+1:03d}')
    for row in state['rows']:
        yield [state['mode'],state['started'],row['id'],row['utc'],row['level'],
               row['rule'],label(row['source']),label(row['destination']),
               row['port'] or '-',row['value'],row.get('review','Open')]


def export(state):
    out = io.StringIO(newline='')
    writer = csv.writer(out)
    writer.writerow(COLUMNS)
    writer.writerows(masked_rows(state))
    return out.getvalue().encode('utf-8-sig')


def pdf(state):
    # A4 landscape, built-in fonts. Only trusted ASCII fields from the sensor.
    rows = list(masked_rows(state))
    pages = max(1,(len(rows)+19)//20)
    objects = [b'<< /Type /Catalog /Pages 2 0 R >>',
               ('<< /Type /Pages /Count %d /Kids ['%pages+
                ' '.join(f'{5+i*2} 0 R' for i in range(pages))+'] >>').encode(),
               b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>',
               b'<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>']
    for page in range(pages):
        content = []
        def line(x,y,s,size=10,font=2,color='0.08 0.16 0.24'):
            safe = str(s).replace('\\','\\\\').replace('(','\\(').replace(')','\\)')
            content.append(f'{color} rg BT /F{font} {size} Tf {x} {y} Td ({safe}) Tj ET')
        line(32,547,'NIDS    /    Alert report',22,1)
        line(650,549,f"{state['mode']}    /    v0.2.0    /    {page+1} of {pages}",11,1,'0 0.42 0.39')
        line(32,520,f"Session start (UTC)  {state['started']}      Selected alerts  {len(rows)}      Addresses masked")
        content.append('0.08 0.16 0.24 rg 32 475 778 26 re f')
        cols = [42,107,186,254,375,462,553,615,682]
        for x,key in zip(cols,['ID','UTC','Level','Rule','Source','Target','Port','Count','Review']):
            line(x,484,key,10,1,'1 1 1')
        for i,row in enumerate(rows[page*20:page*20+20]):
            y = 459-i*19
            if i%2==0:
                content.append(f'0.94 0.96 0.98 rg 32 {y-5} 778 19 re f')
            for x,value in zip(cols,row[2:]):
                line(x,y,value)
        line(32,58,'Counts reflect a 10-second window. Port spread counts distinct ports. Repeated SYN counts packets.',10,1)
        line(32,38,'Aliases apply to this report only. Notes excluded. Review signals before inferring malicious activity.',10)
        stream = '\n'.join(content).encode('ascii')
        objects.extend([f'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 842 595] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {6+page*2} 0 R >>'.encode(),
                        f'<< /Length {len(stream)} >>\nstream\n'.encode()+stream+b'\nendstream'])
    data = bytearray(b'%PDF-1.4\n')
    offsets = []
    for i,obj in enumerate(objects,1):
        offsets.append(len(data))
        data.extend(f'{i} 0 obj\n'.encode()+obj+b'\nendobj\n')
    start = len(data)
    data.extend(f'xref\n0 {len(objects)+1}\n0000000000 65535 f \n'.encode())
    for offset in offsets:
        data.extend(f'{offset:010d} 00000 n \n'.encode())
    data.extend(f'trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n'.encode())
    return bytes(data)
