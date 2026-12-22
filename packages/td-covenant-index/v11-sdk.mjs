// Pinned public WASM. This service never loads a wallet, signer or app profile.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {lstatSync} from 'node:fs';

function file(path,digest) {
  const url=new URL(path,import.meta.url);
  if(!lstatSync(url).isFile())throw Error('public resource type');
  const bytes=readFileSync(url);
  if(createHash('sha256').update(bytes).digest('hex')!==digest) throw Error('public resource digest');
  return bytes;
}

// Verify both bindings and their companion WASM before running either module.
async function initialize(directory,manifest,js,wasm) {
  const base='../../vendor/'+directory+'/';
  if(!lstatSync(new URL(base.slice(0,-1),import.meta.url)).isDirectory())throw Error('public SDK directory');
  file(base+'package.json',manifest);
  file(base+'kaspa.js',js);
  const module=file(base+'kaspa_bg.wasm',wasm);
  const sdk=await import(base+'kaspa.js');
  sdk.initSync({module});
  return sdk;
}
let candidate;
export function comparisonSdk() {
  return candidate??=initialize('sdk23',
    '7eb188256ab673ac36a2773548b64654bea992ab231c484cd229183a83229af1',
    '7c7ccaa470c98e6c60c0aad4da8b721c50d59c649245dc3837e9278487a93bf6',
    'a0e2f48d05519b438e4248d8c8728010af6049af0d41290c1d01c674efcd5eff'
  ).then(sdk=>{
    if(sdk.version()!=='2.3.0')throw Error('comparison SDK version');
    return sdk;
  }).catch(error=>{candidate=undefined;throw error});
}

