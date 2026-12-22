# Read a published index

The loopback service exposes GET requests under `/covenant-index/v2/mainnet/` and `/covenant-index/v2/testnet-10/`. It reads SQLite in a single snapshot for each request. It does not call a node on a lookup.

| Suffix | Result |
| --- | --- |
| `head` | Last signed manifest, including `body.sequence`, `body.stamp.tip`, `body.stamp.daa` and publication time in Unix milliseconds |
| `families` | Family rows in covenant ID order |
| `family/<cid>` | One family by covenant ID |
| `symbol/<symbol>` | Matching family rows using SQLite NOCASE, with ASCII case folding |
| `events/<cid>` | Accepted family events in descending DAA order |
| `transaction/<txid>` | Family events for a transaction |
| `daa/<score>` | Block hashes and canonical flags for the DAA score |
| `feed/<sequence>` | Signed JSON change receipt, including coverage and updated or removed families |

Use lowercase 64-digit hexadecimal IDs, decimal scores and URL-encoded symbol values. The covenant ID identifies the family. More than one family can share a symbol. Keep raw amount strings as integers until applying the verified asset scale. A null field is unknown. A missing row cannot establish a zero balance.

## Example client requests

```sh
base=http://127.0.0.1:8796/covenant-index/v2/mainnet
curl -fsS "$base/head"
curl -fsS "$base/families"
```

For a consistent walk, read `manifest.body.sequence` from `head` and set `?at=<sequence>` on data requests. Pages contain at most 100 entries. For `families` and `symbol` use the last row's `cid` as `after`. For `events`, `transaction` and `daa` pass the returned `next` as `after` while present. If the publication advances, restart the walk at the new sequence. A removed block can share a score with its replacement. Inspect `canonical` and the block hash.

`404` means no matching record or route. `503` can mean an unavailable network, no published checkpoint, displaced branch, stale publication, changed sequence or invalid cursor. Regular data reads expire at five minutes. The last signed `head` and historical receipts remain available for inspection. Check their age separately. A signed head authenticates the operator's claim. It cannot make an old record current.

## Authenticate the data

Pin the operator's Ed25519 `public.pem` via a separate channel. Fetch each publication's `manifest.json` and the exact `catalog.json`, `hints.json` and `changes.json` bytes from its numbered directory. These are static files an operator may distribute separately. Use `verify` from [manifest.mjs](../packages/td-covenant-index/manifest.mjs) to check the network, signature, continuity, file hashes and age. Here `directory` is a local copy of one generation, `pinnedKey` is the PEM and `previous` is the last trusted checkpoint or null for a first snapshot.

```js
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {verify} from './packages/td-covenant-index/manifest.mjs';

export function readSnapshot(directory, network, pinnedKey, previous = null) {
  const load = name => readFileSync(join(directory, name));
  const manifest = JSON.parse(load('manifest.json'));
  const files = Object.fromEntries(['catalog.json', 'hints.json', 'changes.json']
    .map(name => [name, load(name)]));
  const checkpoint = verify(manifest, network, files, pinnedKey, previous, 300000);
  return {checkpoint, catalog: JSON.parse(files['catalog.json'])};
}
```

Save the verified projection and its checkpoint together. The live HTTP query rows are not individually signed. To verify the separate `feed` receipt, use Node's `crypto.verify(null, Buffer.from('td-kcc20/public-delta/v2\0' + receipt.body), pinnedKey, Buffer.from(receipt.signature, 'base64'))` on the original body string. Reject a false result before parsing the body. Check the network, sequence, stamp, previous digest and signed manifest digest against the trusted chain. On a gap or `reset`, obtain an authenticated full snapshot.

`coverage.from` is the exclusive starting hash. `historyJoined` describes continuity inside the retained range. It says nothing about blocks before that hash. A family can be `partial` or `conflict`. Even a `complete` summary requires separate live output verification before use for spending. The service exposes no wallet lookup, private signing, payment or transaction submission endpoint.
