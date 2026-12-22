# KCC20 Indexer

[Download the MIT release](https://github.com/token-depot/kcc20-indexer/releases/tag/v0.2.2) · [Node setup](docs/NODE.md) · [HTTP API](docs/API.md)

Run an independent index of KCC20 activity on Kaspa Mainnet, Testnet-10 or both. You choose the Kaspa nodes, own the SQLite databases and sign your own catalogs. You can serve lookups to a wallet, explorer or another operator without a Token Depot account.

## Use the free public API

[Token Depot’s hosted preview](https://token-depot.com/kcc20-api/) supports Mainnet and Testnet-10 lookups without an API key. Start with the [Mainnet head](https://token-depot.com/covenant-index/v2/mainnet/head) or [TN10 head](https://token-depot.com/covenant-index/v2/testnet-10/head). The limit is 5 requests per second per IP across both networks. See the [hosted guide](docs/HOSTED.md) for examples, the publication key fingerprint and rate limits.

## Run an independent indexer

**Operator preview v0.2.2.** The standalone launcher and portable node patch have not been run or tested as a release. Use this index for discovery. Verify any outputs against live chain evidence before relying on them for a payment.

## Recovery in v0.2.2

On **Mainnet and Testnet-10**, the writer using the optional node filter now switches to bounded reads from both sources when the writer observes a gap of **120 DAA or more**. It continues from the last committed block, waits for independent confirmation and returns to filtering once caught up. Recovery can temporarily use more bandwidth. The standard wRPC path is unchanged.

**Already running an indexer?** [Upgrade using your existing state](docs/OPERATIONS.md#upgrading-to-022). Skip `init`. The operator guide also covers [memory pressure](docs/OPERATIONS.md#memory-monitoring) and [task limits](docs/OPERATIONS.md#task-monitoring).

## Supply and ownership

The [signed metrics report](docs/API.md#supply-and-holder-metrics) separates outstanding tokens from circulating and reserved amounts. It counts each positive wallet, script or covenant identity once. Two supported Kasseal curve builds are recognized from their program commitments on either network, without a ticker list. Unrecognized programs can leave individual figures unavailable.

## What the index covers

- Recognizes supported KCC20 deployments and transfers from accepted transactions, covenant IDs, programs and spending evidence. An issuer need not register with Token Depot or add a public label.
- Records the selected block hash, its parent, DAA score and a local revision alongside each committed change. Restarts resume at the durable hash. A DAA score alone cannot identify a branch.
- Maintains family summaries, deployment records, live outputs and event indexes. Signs catalogs and changes with a different operator key for each network.
- Includes an optional [Linux node filter](docs/NODE.md) to reduce transaction traffic. The default path uses standard Borsh wRPC and filters in the indexer. Both preserve new deployment candidates.

**Choose your starting point before initialization.** By default you start just behind the current tip. Your first catalog can be empty. To cover an existing family, choose a selected block **before** its deployment that both sources still retain. The index records coverage after that block. It cannot reconstruct pruned history or attest to balances that predate its evidence.

## Install

Use a dedicated non-root Linux account, Node.js 24 or newer with `node:sqlite` and WebSocket, a local writable filesystem and an accurate clock. Keep the database off network mounts. Git is optional if you received the release ZIP. The SDK and public program artifacts are bundled. There is no npm installation step.

```sh
git clone --branch v0.2.2 https://github.com/token-depot/kcc20-indexer.git
cd kcc20-indexer
```

For a ZIP, download [kcc20-indexer-0.2.2.zip](https://github.com/token-depot/kcc20-indexer/releases/download/v0.2.2/kcc20-indexer-0.2.2.zip) and [SHA256SUMS.txt](https://github.com/token-depot/kcc20-indexer/releases/download/v0.2.2/SHA256SUMS.txt) into the same directory. Run `sha256sum -c SHA256SUMS.txt` before extracting the ZIP. Enter `kcc20-indexer-0.2.2`.

You need **two independently operated, synchronized Kaspa Borsh wRPC sources per network** supporting the 2.3.0 virtual-chain API, including accepted IDs and full V2 transaction data with spent entries. Use a local node for the primary and a second node you trust for corroboration. Two aliases of the same server do not provide independent evidence. See [node setup](docs/NODE.md) for listener options, remote tunnels and filter installation.

## Mainnet first

The initialization commands below are for new indexes only. If you have an existing database, follow the [upgrade steps](docs/OPERATIONS.md#upgrading-to-022).

These commands use a local primary on port 17110 and a second node forwarded to loopback port 18110. Substitute your own endpoints. Use `wss://` outside loopback. Do not put credentials in a URL.

```sh
export KCC20_HOME="$HOME/.local/share/kcc20-indexer"
export KCC20_RPC=ws://127.0.0.1:17110
export KCC20_WITNESS=ws://127.0.0.1:18110
node operator.mjs init mainnet
node operator.mjs run mainnet
```

`init` runs once. It confirms the same selected anchor with both sources at a blue-score depth of at least 12, creates a private database and an Ed25519 publication key, and refuses to overwrite an existing network. For a particular retained starting block, replace the init line with `KCC20_ANCHOR=your_64_hex_block_hash node operator.mjs init mainnet`. Use a lowercase hash, never a DAA score or transaction ID.

`run` stays in the foreground. Look for `resume` and then `published` in its JSON logs. Publication begins after confirmed progress and checks against both sources. Stop with Ctrl-C or SIGTERM. For a restart use only `run` with the same settings.

## Testnet-10

Use a second shell with TN10 endpoints. Each writer uses a separate network directory and lock. A single lookup process can serve both.

```sh
export KCC20_HOME="$HOME/.local/share/kcc20-indexer"
export KCC20_RPC=ws://127.0.0.1:17210
export KCC20_WITNESS=ws://127.0.0.1:18210
node operator.mjs init testnet-10
node operator.mjs run testnet-10
```

## Serve the index

From the same release directory and account, with the same `KCC20_HOME`, run the following in another shell. Status reads the local checkpoint and the last publication without contacting a node.

```sh
node operator.mjs status mainnet
node operator.mjs status testnet-10
node operator.mjs serve
```

Skip status for a network you have not initialized. The HTTP service listens on `127.0.0.1:8796`. Set `KCC20_PORT` to select another unprivileged port. Start with `/covenant-index/v2/mainnet/head` and `/covenant-index/v2/mainnet/families`. Substitute `testnet-10` for TN10.

To help other people use your index, share your HTTPS lookup URL, network, public key fingerprint and starting checkpoint. Give them the matching `public.pem` independently. Keep `signing.pem`, SQLite files, logs and the state directory private. Running a new indexer does not automatically register it in someone else's wallet.

- [Query the index and verify publications](docs/API.md)
- [Run continuously, back up and recover](docs/OPERATIONS.md)
- [KCC20 community specification](https://github.com/token-depot/kcc20-specification)

## Scope

This package covers the independent KCC20 index. It records some D-Stablecoin deployment candidates. It does not run the oracle, verify all stablecoin vaults, settle offers, manage funds, or provide hosted billing. No production snapshots, wallet data or operator keys are included.

## License

Token Depot releases its indexer code under the [MIT License](LICENSE). Anyone can run, modify and redistribute it with the license notice. The bundled Kaspa SDK, upstream node code and Argent reference artifact retain their [third-party notices](THIRD_PARTY.md).
