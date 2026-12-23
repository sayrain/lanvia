"""Rebuild the diagnostic country index from a locally supplied DB-IP Lite CSV.gz."""
import gzip
import hashlib
import json
from pathlib import Path
import socket
import sys

source = 'https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz'
expected = 'e6737dffa9fa0b5586ae25ccfebfd8fcc3d81bcc85e842735d414495a1c50fa0'
dest = Path(__file__).resolve().parents[1] / 'internal/engine/country'


def build(archive):
    # Each family covers the entire address space, including explicit ZZ ranges.
    # With no gaps or overlaps we only need the inclusive end of each range.
    tables = {socket.AF_INET: bytearray(), socket.AF_INET6: bytearray()}
    next_address = dict.fromkeys(tables, 0)
    digest = hashlib.sha256()
    with gzip.open(archive) as rows:
        for row in rows:
            digest.update(row)
            first, last, code = row.decode('ascii').strip().split(',')
            family = socket.AF_INET6 if ':' in first else socket.AF_INET
            start = socket.inet_pton(family, first)
            end = socket.inet_pton(family, last)
            if (int.from_bytes(start, 'big') != next_address[family] or end < start or
                    len(code) != 2 or not code.isalpha() or not code.isupper()):
                raise ValueError('Invalid or non-contiguous country range')
            tables[family].extend(end + code.encode('ascii'))
            next_address[family] = int.from_bytes(end, 'big') + 1
    if digest.hexdigest() != expected or next_address != {socket.AF_INET: 1 << 32, socket.AF_INET6: 1 << 128}:
        raise ValueError('Unexpected DB-IP release or incomplete data')
    v4, v6 = tables[socket.AF_INET], tables[socket.AF_INET6]
    data = len(v4).to_bytes(4, 'big') + v4 + v6
    meta = {
        'name': 'DB-IP IP to Country Lite', 'version': '2026-12', 'source': source,
        'license': 'CC-BY-4.0', 'licenseUrl': 'https://creativecommons.org/licenses/by/4.0/',
        'attribution': 'IP Geolocation by DB-IP (https://db-ip.com/)',
        'csvSha256': expected, 'ipv4': len(v4) // 6, 'ipv6': len(v6) // 18,
        'transformation': 'Converted CSV ranges to sorted binary end addresses and country codes for offline diagnostics.',
        'outputSha256': hashlib.sha256(data).hexdigest(),
    }
    dest.mkdir(exist_ok=True)
    (dest / 'ranges.bin').write_bytes(data)
    (dest / 'source.json').write_text(json.dumps(meta, indent=2) + '\n')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('usage: python3 tools/countries.py dbip-country-lite-2026-12.csv.gz')
    build(sys.argv[1])
