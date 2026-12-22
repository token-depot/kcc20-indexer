# Token Depot public KCC20 Index API

[Developer page](https://token-depot.com/kcc20-api/) · [API reference](API.md) · [Run your own index](../README.md)

Use the free hosted preview for read-only KCC20 data on Kaspa Mainnet and Testnet-10. No account, API key, wallet connection or payment is required. The public service accepts HTTPS GET requests and returns JSON. Raw Kaspa node RPC, wallet operations and transaction submission are outside its scope.

| Network | Latest signed publication | Family list |
| --- | --- | --- |
| Mainnet | [head](https://token-depot.com/covenant-index/v2/mainnet/head) | [families](https://token-depot.com/covenant-index/v2/mainnet/families) |
| Testnet-10 | [head](https://token-depot.com/covenant-index/v2/testnet-10/head) | [families](https://token-depot.com/covenant-index/v2/testnet-10/families) |

## Start here

```sh
base=https://token-depot.com/covenant-index/v2/mainnet
curl -fsS "$base/head"
curl -fsS "$base/families"
```

Browser applications can send simple cross-origin GET requests without credentials. The example uses the last published sequence for a consistent read. Check the signature and coverage separately before relying on any value.

```js
const base = 'https://token-depot.com/covenant-index/v2/mainnet/';
async function read(path) {
  const response = await fetch(base + path, {credentials: 'omit'});
  if (!response.ok) throw new Error('KCC20 HTTP ' + response.status);
  return response.json();
}
const {manifest} = await read('head');
const {rows} = await read('families?at=' + manifest.body.sequence);
console.log(rows);
```

## Fair use and errors

- Up to 5 requests per second per source IP, shared across networks. A short burst of 10 extra requests is allowed when the bucket is clear. The overall service limit is 25 requests per second with a short burst allowance.
- On HTTP 429 respect `Retry-After` and back off exponentially with jitter. On 503, pause before requesting a fresh head. If the sequence changed, restart pagination at the new sequence. Never convert missing or stale data to a zero balance.
- Cache results by network and publication sequence. Avoid polling more often than necessary. For sustained high volume, [operate a local copy](../README.md). Preview availability and throughput are best effort.
- The API access log records time, status, response size, duration and rate-limit outcome. Never send secrets, keys or private wallet information in requests.

## Verify publications

Token Depot publishes the [Ed25519 public key](https://token-depot.com/covenant-index/v1/public.pem) for its hosted feeds. The SHA-256 of the exact PEM file at launch is `c071f87c4f71078c04334d39f1dbd583abe59e0774d03fa5750cef713b647a66`. Pin the key independently. A self-hosted operator generates their own key.

The static [Mainnet manifest](https://token-depot.com/covenant-index/v1/mainnet/latest.json) and [Testnet-10 manifest](https://token-depot.com/covenant-index/v1/testnet-10/latest.json) reference numbered snapshot directories. For a selected network and sequence, the directory is `https://token-depot.com/covenant-index/v1/<network>/<sequence>/`. Read `manifest.json`, `catalog.json`, `hints.json` and `changes.json` together and apply the [verification instructions](API.md#authenticate-the-data). A new static generation can appear just before the lookup database commits it. Match the sequence and digest before combining results.

The signed head and feed receipts authenticate publications. Query rows are unsigned. Check freshness, partial coverage and conflicts, and verify current outputs independently before spending.

## Supply and holder lookups

Use [Mainnet metrics](https://token-depot.com/covenant-index/v2/mainnet/metrics) or [Testnet-10 metrics](https://token-depot.com/covenant-index/v2/testnet-10/metrics) for signed reports. The [Explorer](https://token-depot.com/explorer.html) displays per-family totals. See [field definitions and signature verification](API.md#supply-and-holder-metrics) for use in your own application.
