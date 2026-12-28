// Independent EXIT/0 alpha verifier and continuation writer (Node standard library).
import { createHash, createPublicKey, createPrivateKey, verify as signatureVerify, sign as signatureSign } from 'node:crypto';
import { readFileSync, writeFileSync, statSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const FORMAT = 'exit0/bundle/1', MAX_BYTES = 1048576, MAX_EVENTS = 256,
      MAX_FIELDS = 64, MAX_DELEGATES = 64, MAX_VALUE = 512;
const DOMAIN = Buffer.from('EXIT0-EVENT-V1\0', 'ascii');
const HEX64 = /^[0-9a-f]{64}$/, HEX128 = /^[0-9a-f]{128}$/, FIELD = /^[a-z][a-z0-9_.-]{0,63}$/;
const SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
function need(x, why) { if (!x) throw new Error(why); }
const isObj = x => typeof x === 'object' && x !== null && !Array.isArray(x);
const ascii = s => typeof s === 'string' && !/[^\x20-\x7e]/.test(s);
const match = (x, rx) => typeof x === 'string' && rx.test(x) && !x.includes('\n') && !x.includes('\r');
const validValue = x => ascii(x) && x.length <= MAX_VALUE;
function canonText(x, depth=0) {
  need(depth <= 12, 'too deep');
  if (typeof x === 'string') { need(ascii(x),'non-ASCII'); return JSON.stringify(x); }
  if (typeof x === 'number') { need(Number.isSafeInteger(x) && x >= 0,'invalid integer'); return String(x); }
  if (Array.isArray(x)) { need(x.length <= MAX_EVENTS,'array too long'); return '['+x.map(y=>canonText(y,depth+1)).join(',')+']'; }
  if (isObj(x)) {
    const keys = Object.keys(x).sort();
    need(keys.length <= MAX_FIELDS && keys.every(ascii),'invalid keys');
    return '{'+keys.map(k=>JSON.stringify(k)+':'+canonText(x[k],depth+1)).join(',')+'}';
  }
  throw new Error('unsupported value');
}
export const canonical = x => Buffer.from(canonText(x), 'ascii');
export function decode(raw) {
  need(Buffer.isBuffer(raw) && raw.length>0 && raw.length<=MAX_BYTES, 'invalid wire length');
  need(!raw.some(v=>v>127),'non-ASCII wire');
  const obj=JSON.parse(raw.toString('ascii'));
  need(raw.equals(canonical(obj)) && isObj(obj),'noncanonical encoding');
  return obj;
}
function exact(x, keys) {
  need(isObj(x) && Object.keys(x).sort().join('\0') === [...keys].sort().join('\0'),'unexpected fields');
}
function publicKey(hex) {
  need(match(hex,HEX64),'invalid actor');
  return createPublicKey({key:Buffer.concat([SPKI,Buffer.from(hex,'hex')]),format:'der',type:'spki'});
}
function signedBytes(b) { return Buffer.concat([DOMAIN,canonical(b)]); }
function checkSignature(e) {
  exact(e,['body','sig']);
  need(isObj(e.body) && match(e.sig,HEX128),'bad signature encoding');
  need(signatureVerify(null,signedBytes(e.body),publicKey(e.body.actor),Buffer.from(e.sig,'hex')),'invalid signature');
  return e.body;
}
function eid(e) { return createHash('sha256').update(canonical(e)).digest('hex'); }
function keyMap() { return Object.create(null); }
export function verify(bundle) {
  need(canonical(bundle).length<=MAX_BYTES,'oversize');
  exact(bundle,['format','events']);
  need(bundle.format===FORMAT&&Array.isArray(bundle.events)&&bundle.events.length>0&&bundle.events.length<=MAX_EVENTS,'bad bundle');
  const [first,...rest]=bundle.events, root=checkSignature(first);
  exact(root,['v','kind','actor','nonce','state']);
  need(root.v===1&&root.kind==='genesis'&&match(root.nonce,HEX64),'invalid genesis');
  need(isObj(root.state)&&Object.keys(root.state).length<=MAX_FIELDS,'invalid state');
  let state=keyMap(), grants=keyMap();
  for(const [k,v] of Object.entries(root.state)) { need(match(k,FIELD)&&validValue(v),'bad state'); state[k]=v; }
  const owner=root.actor, object_id=eid(first), history=[object_id];
  const common=['v','kind','actor','object','parent','n'];
  rest.forEach((e,i)=>{
    const b=checkSignature(e), n=i+1;
    const extras=b.kind==='set'?['key','value']:b.kind==='grant'?['delegate','keys']:b.kind==='revoke'?['delegate']:null;
    need(extras!==null,'unknown operation');
    exact(b,[...common,...extras]);
    need(b.v===1&&b.n===n&&b.object===object_id&&b.parent===history.at(-1),'invalid continuity');
    if(b.kind==='set') {
      need(match(b.key,FIELD)&&validValue(b.value),'invalid set');
      need(b.actor===owner||(grants[b.actor]||[]).includes(b.key),'unauthorized set');
      need(Object.hasOwn(state,b.key)||Object.keys(state).length<MAX_FIELDS,'state limit');
      state[b.key]=b.value;
    } else {
      need(b.actor===owner&&match(b.delegate,HEX64)&&b.delegate!==owner,'unauthorized grant administration');
      if(b.kind==='grant') {
        need(Array.isArray(b.keys)&&b.keys.length>0&&b.keys.length<=MAX_FIELDS&&b.keys.every(k=>match(k,FIELD)),'invalid keys');
        need(b.keys.every((k,i)=>i===0||b.keys[i-1]<k),'keys not sorted unique');
        need(Object.hasOwn(grants,b.delegate)||Object.keys(grants).length<MAX_DELEGATES,'delegate limit');
        grants[b.delegate]=[...b.keys];
      } else { need(Object.hasOwn(grants,b.delegate),'inactive delegate'); delete grants[b.delegate]; }
    }
    history.push(eid(e));
  });
  return {object_id,head:history.at(-1),owner,state,grants,history};
}
export function appendSet(bundle, seed, field, value) {
  const v=verify(bundle);
  need(Buffer.isBuffer(seed)&&seed.length===32,'seed must be exactly 32 bytes');
  const priv=createPrivateKey({key:Buffer.concat([PKCS8,seed]),format:'der',type:'pkcs8'});
  const actor=createPublicKey(priv).export({format:'der',type:'spki'}).subarray(-32).toString('hex');
  const body={v:1,kind:'set',actor,object:v.object_id,parent:v.head,n:v.history.length,key:field,value};
  const sig=signatureSign(null,signedBytes(body),priv).toString('hex');
  const out={format:FORMAT,events:[...bundle.events,{body,sig}]};
  verify(out);
  return decode(canonical(out));
}
export function compare(a,b) {
  const x=verify(a),y=verify(b);
  if(x.object_id!==y.object_id)return 'different-object';
  const prefix=(p,q)=>p.length<=q.length&&p.every((id,i)=>id===q[i]);
  if(x.history.length===y.history.length&&prefix(x.history,y.history))return 'equal';
  if(prefix(x.history,y.history))return 'a-ancestor';
  if(prefix(y.history,x.history))return 'b-ancestor';
  return 'fork-quarantine';
}
// CLI: verify <bundle>; compare <a> <b>; set <bundle> <seed-file> <field> <value> <output>.
// Seed file is separate and is never embedded in a portable object.
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  try {
    const [cmd,...args]=process.argv.slice(2);
    const load=p=>{ need(statSync(p).isFile()&&statSync(p).size<=MAX_BYTES,'invalid bundle file'); return decode(readFileSync(p)); };
    if(cmd==='verify'&&args.length===1) console.log(JSON.stringify(verify(load(args[0]))));
    else if(cmd==='compare'&&args.length===2) console.log(compare(load(args[0]),load(args[1])));
    else if(cmd==='set'&&args.length===5) {
      const [src,seed,k,v,dst]=args;
      need(statSync(seed).isFile()&&statSync(seed).size===32,'invalid seed file');
      writeFileSync(dst,canonical(appendSet(load(src),readFileSync(seed),k,v)),{flag:'wx',mode:0o600});
    } else throw new Error('invalid invocation');
  } catch(e) { console.error('EXIT/0 rejected:',e.message); process.exitCode=1; }
}
