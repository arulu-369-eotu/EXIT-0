"""Bounded release hygiene and public evidence self-consistency checks."""
from pathlib import Path
import sys, json, re
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from exit0 import decode, verify
from exit0.challenge import check_continuation
from dataclasses import asdict
ROOT=Path(__file__).resolve().parents[1]
required=['LICENSE','MANIFESTO.md','CONTRIBUTING.md','SECURITY.md','GOVERNANCE.md',
          'docs/RFC-0001.md','docs/THREAT-MODEL.md','docs/VALIDATION.md',
          '.github/workflows/ci.yml','rust/Cargo.toml','swift/Package.swift']
for path in required:
    if not (ROOT/path).is_file(): raise SystemExit(f'missing: {path}')
license_text=(ROOT/'LICENSE').read_text()
if 'Apache License' not in license_text or 'Version 2.0' not in license_text:
    raise SystemExit('invalid license marker')
# This is conservative hygiene, not a comprehensive secret scanner.
danger=[re.compile(r'-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----'),
        re.compile(r'\bgh[pousr]_[A-Za-z0-9]{30,}\b'),
        re.compile(r'\bAKIA[A-Z0-9]{16}\b')]
# Spell patterns in source without including an actual credential.
for f in ROOT.rglob('*'):
    if not f.is_file() or any(x in f.relative_to(ROOT).parts for x in ('.git','.venv','target','.build','__pycache__')):
        continue
    if f.suffix in ('.key','.seed','.pem','.p12','.pfx'): raise SystemExit(f'key file forbidden: {f.relative_to(ROOT)}')
    if f==Path(__file__).resolve(): continue
    data=f.read_bytes()
    if len(data)>2_000_000: raise SystemExit(f'oversize release artifact: {f.relative_to(ROOT)}')
    try: text=data.decode('utf-8')
    except UnicodeDecodeError: continue
    if any(p.search(text) for p in danger): raise SystemExit(f'potential key/credential: {f.relative_to(ROOT)}')
d=ROOT/'docs/demo-evidence'
r=json.loads((d/'receipt.json').read_text())['receipt']
before=decode((d/'before.json').read_bytes()); after=decode((d/'after.json').read_bytes())
assert asdict(check_continuation(before,after,r['challenge'],r['actor'],r['object_id'],r['before_head']))==r
print('PASS: required release material, basic credential hygiene, and demonstration self-consistency')
