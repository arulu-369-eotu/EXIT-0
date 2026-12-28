// Local conformance harness only; never expose as a network service.
import { readFileSync } from 'node:fs';
import { decode, verify } from '../js/exit0.mjs';
const src=readFileSync(process.argv[2], 'utf8');
if(src.length > 12_000_000) throw new Error('corpus exceeds local harness limit');
const input=JSON.parse(src);
if(!Array.isArray(input)||input.length>1024) throw new Error('bad corpus');
const output=input.map(({id,wire})=>{
  try{
    if(typeof wire!=='string'||wire.length%2!==0||!/^[0-9a-f]*$/.test(wire)) throw new Error('bad hex');
    const view=verify(decode(Buffer.from(wire,'hex')));
    return {id,accepted:true,view};
  }catch{ return {id,accepted:false}; }
});
console.log(JSON.stringify(output));
