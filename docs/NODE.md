# Connect Kaspa nodes

## Standard wRPC

Use an already synchronized Kaspa node with Borsh wRPC enabled, or provision one following the [Kaspa node instructions](https://github.com/kaspanet/rusty-kaspa/tree/2607c4629fe3eddad4e957247c6955358fc96e04). The indexer never starts, stops or reconfigures your nodes. Keep each node's chain data separate. Never run a second process against a live data directory.

For new nodes, the relevant listener arguments are shown below. Keep existing node settings when adding a listener. Run one command per node, in its own environment.

```sh
kaspad --rpclisten-borsh=127.0.0.1:17110
kaspad --testnet --netsuffix=10 --rpclisten-borsh=127.0.0.1:17210
```

Keep unsafe RPC disabled. A node must serve the virtual chain, full accepted transactions, previous output information, selected headers and DAG status for the chosen range. A plain block explorer REST API or JSON wRPC listener cannot supply this interface. Use the pinned Kaspa release below for compatibility.

For the second source, use a separately operated node you have permission to access. An SSH tunnel can keep its listener private. Replace `reader@witness-host` with your account and host. Use just the forwarding lines for the networks it runs.

```sh
ssh -N -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:18110:127.0.0.1:17110 \
  -L 127.0.0.1:18210:127.0.0.1:17210 reader@witness-host
```

Alternatively set `KCC20_WITNESS` to the independent node's Borsh WSS endpoint. Both sources must agree on the network and initial anchor. An unsynchronized or pruned source can block progress.

## Optional node-side filter for Linux

Use this when moving every accepted transaction through wRPC is too expensive. The [patch](../node/kaspa-2.3.0.patch) adds a local Unix socket and a bounded cache to a **separate build of kaspad**. The unmodified wRPC interface remains necessary for chain checks and branch recovery. Only the primary node uses the patch. For efficient direct lookups the second source should implement `getTransactionsByAcceptingBlock`. Both nodes must support full V2 reads for recovery.

From the indexer repository, build in a clean sibling checkout. Install Git, Rust 1.95 or newer, Cargo, a C/C++ toolchain, Clang, libclang, CMake, pkg-config, OpenSSL development files and protoc as described by the upstream project. This patch targets one commit. Review it before deploying a custom node.

```sh
patchfile="$PWD/node/kaspa-2.3.0.patch"
git clone https://github.com/kaspanet/rusty-kaspa.git ../kaspa-kcc20
cd ../kaspa-kcc20
git checkout --detach 2607c4629fe3eddad4e957247c6955358fc96e04
git apply "$patchfile" &&
  cargo build --locked --release -p kaspad --bin kaspad
```

For a new Mainnet instance, set the following environment in the **node** shell. The listener activates only for the matching network. Use a private, local directory with a short absolute path and mode 0700 owned by the same dedicated Linux user as the two processes.

```sh
export KCC20_FEED_NETWORK=mainnet
install -d -m 0700 "$HOME/.kcc20-sockets"
export KCC20_SOCKET="$HOME/.kcc20-sockets/mainnet.sock"
./target/release/kaspad --rpclisten-borsh=127.0.0.1:17110
```

For TN10 use `KCC20_FEED_NETWORK=testnet-10`, socket name `testnet-10.sock` and the TN10 listener arguments above. For a supervised deployment use an account-owned directory outside the protected home directory, such as `/run/kcc20`, created at service startup. The socket mode is 0600. A stale socket after an unclean exit needs operator attention. Confirm the old node is stopped and the path is its socket before clearing that path.

In the **indexer** shell, set `KCC20_SOCKET` to the exact same absolute path for that network, keep both RPC variables and follow the [startup instructions](../README.md). An existing index needs only `run`. Look for `node-selection` in JSON logs. `seen` counts transactions considered, `sent` counts candidates returned and `hits` counts cached blocks. The node still validates the chain.

The filter follows known covenant IDs and their spends. It also keeps potential creations, matching script patterns, recognized dispatch tags and related inputs so an unknown deployment can be classified. A cached selection is valid only for its policy. On a cache miss the patched node selects locally from retained transactions. The indexer compares selected hashes and candidate bodies with the witness. This cannot prove that a faulty filter omitted nothing. Unsupported program variants can remain unclassified.

A missing socket or conflicting evidence prevents an ordinary filtered advance. The writer retries from its committed cursor. Branch changes use bounded full wRPC recovery. If the direct witness lookup disconnects, the writer makes a fresh connection to the configured sources. Repeated failures or an unsupported method trigger [recovery at the same checkpoint](OPERATIONS.md#witness-recovery). To switch back to standard ingestion, stop only the indexer, unset `KCC20_SOCKET` and resume with `run`. The same database and key remain in use.
