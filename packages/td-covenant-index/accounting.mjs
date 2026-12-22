// Public enrollment pins from OMA 0.3.365 tdpro-profile.mjs (ec8325a4…).
// An initial allocation is never evidence of the cap on its own.
export const enrolled=[
  {
    "symbol": "TDPLUS",
    "cid": "3cd1c6613430a2071c1f88d6f1d2d2fddf5c8c289de611c58ed2d3e6732f6baf",
    "txid": "8e2b6b0fd533c4f884b7e14abcc06a61093cec6ece128b2c1d57d5f49e1c2e30",
    "initial": "1000",
    "genesis": [
      {
        "index": 0,
        "script": "0000aa204205a3aaaeb3bfa74eedbc1235eeadcbe5ab95a6b627b9b59d2ebf1e8e9e6c6a87",
        "carrier": "100000000"
      },
      {
        "index": 1,
        "script": "0000aa20a969ad733f416e2551d1ce040b37b98968ff7cd5c42dd7b6152b399c5ecfe26087",
        "carrier": "100000000"
      }
    ]
  },
  {
    "symbol": "TDPRO",
    "cid": "fd2f26d947da16c7cb4a8564ee8ed42aa875f68c0f5b0f60173049cac5acfac9",
    "txid": "409ed90ac9360f269dedb5d4360e358fb3ebd2e498fba8761708791cb50a0b63",
    "initial": "10000",
    "genesis": [
      {
        "index": 0,
        "script": "0000aa203d1d3fccf47e7f35e756712cf63644f0d63f0e8a6c3cec5812267524dd807edd87",
        "carrier": "100000000"
      },
      {
        "index": 1,
        "script": "0000aa20b968dd4fa8aa3f48202237ae5ca32187a35fab599f491090202da27c5e64899087",
        "carrier": "100000000"
      }
    ]
  },
  {
    "symbol": "TDETL",
    "cid": "68caf76507ae13c919860c718a1b323efd9b007934ddde48059fe17f423ea708",
    "txid": "fd8ec08fdb83c90060e7487255ecd806069fad16e4633334bbdec92ddb2172af",
    "initial": "100",
    "genesis": [
      {
        "index": 0,
        "script": "0000aa20e54cb4295d09e9a6b0dd4d4e70230f33f8f7f0cbd2a98d7cb076978f6587024987",
        "carrier": "100000000"
      },
      {
        "index": 1,
        "script": "0000aa206c667c7d35bc78e0e679cb9bb3f73c90509bfdceeee5f27caea279400cab767f87",
        "carrier": "100000000"
      }
    ]
  }
];
export const known=new Map(enrolled.map(f=>[f.cid,f]));
export const sphereProfile=Object.freeze({"symbol":"SPHERE","cid":"e92485f0d8cb4c0c6ab25f6c634bd440eaa18d1e927b4706cde80040204c4119","txid":"beba693c26ad9363c93b159121c9d51a64789bc927d63af4d7c2a4f2f5289281","genesis":[{"index":0,"carrier":"1000000000","script":"0000aa209a503d70ba1e54261d3164be18660364cdcb6774e5a313e1983376be9202820f87"}]});
export const kusdtProfile=Object.freeze({"symbol":"kUSDT","cid":"50b3477e7368d0c5bfbd64483b4607350ec411377972f33e40b2d4b6d1513fd3","txid":"afce547ddefcca0c1fc4877726095dd50e32f10f80028d9adc3244975934fe7d","genesis":[{"index":0,"carrier":"500000000","script":"0000aa2006cd97cd8f495a58d3179728247d1aae76b3e09c08233bf1ce190e9e1fa2cb2887"},{"index":1,"carrier":"200000000","script":"0000aa20a47c33741ded5eb493da4765438ac631c260e14a38fb066d54692c17b6c04fa887"}]});
const specialists=new Map([['e92485f0d8cb4c0c6ab25f6c634bd440eaa18d1e927b4706cde80040204c4119',{symbol:'SPHERE',decimals:8}],['50b3477e7368d0c5bfbd64483b4607350ec411377972f33e40b2d4b6d1513fd3',{symbol:'kUSDT',decimals:6}]]);
export function label(network,cid,metadata) {
  const fixed=network==='mainnet'?(known.has(cid)?{symbol:known.get(cid).symbol,decimals:0}:specialists.get(cid)):null;
  const claimed={};
  if(metadata) {
    for(const key of ['name','symbol']) {
      const v=metadata[key];
      if(typeof v==='string' && /^[\p{L}\p{N} ._+\-]{1,64}$/u.test(v) && !/^[a-f0-9]{64}$/i.test(v))claimed[key]=v;
    }
    if(Number.isInteger(metadata.decimals)&&metadata.decimals>=0&&metadata.decimals<=18)claimed.decimals=metadata.decimals;
  }
  if(fixed&&['symbol','decimals'].some(key=>Object.hasOwn(claimed,key)&&fixed[key]!==claimed[key]))
    return {source:'conflict',...fixed};
  return Object.keys(claimed).length?{source:'declaration',...claimed}:fixed?{source:'enrollment',...fixed}:{source:'unlabelled'};
}
// Different issuer policies require explicit, separately proved inputs.
export function account({policy,controller,issued,burned,holders,unknown,historyComplete,cap,liveComplete=true}) {
  let maximum=null,total=null,burn=null,current=null,count=null;
  if(policy==='oma-lifetime' && controller) {
    maximum=BigInt(controller.maxSupplyRaw);
    total=maximum-BigInt(controller.remainingRaw);
  } else if(['renewable','sphere-epoch'].includes(policy)&&cap!=null) maximum=BigInt(cap);
  // An uninterpreted issuer does not inherit lifetime issuance or a zero
  // burn total just because the block interval is continuous.
  const proved=policy==='oma-lifetime'?!!controller:
    (policy==='renewable'||policy==='sphere-epoch')&&cap!=null&&issued!=null;
  if(proved&&total===null&&historyComplete&&issued!=null)total=BigInt(issued);
  if(proved&&historyComplete&&burned!=null)burn=BigInt(burned);
  if(!unknown && liveComplete) {
    const addresses=new Set();
    let sum=0n,ambiguous=false;
    for(const h of holders){
      const raw=BigInt(h.amountRaw);
      if(raw<0n)throw Error('negative holder amount');
      if(raw===0n)continue;
      if(h.role!=null&&h.role!=='holder')throw Error('non-holder in positive holder set');
      sum+=raw;
      // Include covenant identities. Different ownership schemes use separate namespaces.
      // Deduplicate the identified address, never count UTXOs as people.
      if([0,3,4].includes(h.ownerScheme)&&/^[0-9a-f]{64}$/.test(h.ownerHex))
        addresses.add(h.ownerScheme+':'+h.ownerHex);
      else ambiguous=true;
    }
    current=sum;
    if(!ambiguous)count=addresses.size;
  }
  const mismatch=total!==null&&(total<0n||burn!==null&&(total<burn||current!==null&&total-burn!==current))||
    maximum!==null&&(maximum<0n||current!==null&&current>maximum);
  const raw=n=>n===null||mismatch?null:String(n);
  return {maximumIssuable:raw(maximum),totalIssued:raw(total),totalBurned:raw(burn),
    outstanding:raw(current),holderCount:mismatch?null:count,
    status:mismatch?'conflict':[maximum,total,burn,current,count].includes(null)?'partial':'complete'};
}
