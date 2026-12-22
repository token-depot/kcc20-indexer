# Operator guide

## State and process ownership

Use one writer per network. Use a single `serve` process for both networks. The default state directory is `~/.local/share/kcc20-indexer`. Keep the directory mode 0700, files 0600 and the account consistent between initialization and the service. Each network owns the following files.

| Path relative to the network directory | Purpose |
| --- | --- |
| `<network>.db` and SQLite sidecars | Ledger, block hashes, indexed facts, checkpoint history and publication receipts |
| `signing.pem` | Private publication key, unique to this installation and network |
| `public.pem` | Public verification key to distribute separately |
| `exports/<network>/latest.json` | Last signed manifest pointer |
| `exports/<network>/<sequence>/` | Signed manifest, catalog, sealed hints and changes |

The writer uses a separate SQLite lock file in the state root. A stopped process releases its lock. Never remove an active lock or edit a cursor. Keep the root on one local filesystem. A generation can become visible on disk just before its receipt commits to SQLite. Read the HTTP head to see the committed publication.

## Optional systemd installation

The [writer template](../examples/kcc20@.service) and [lookup unit](../examples/kcc20-lookup.service) assume a dedicated `kcc20` account and group, a release at `/opt/kcc20-indexer`, Node 24+ at `/usr/bin/node` and private state at `/var/lib/kcc20`. Adjust these paths before installing. If using the filter, ensure the directory containing the socket is visible to the service. Ensure your witness connection or tunnel also survives reboot.

Provision the account and directories once. Copy the extracted release into the application directory as root. The service account only needs read access to the release. Create `/etc/kcc20/mainnet.env` using these example settings for a local node and the [second node tunnel](NODE.md).

```ini
KCC20_RPC=ws://127.0.0.1:17110
KCC20_WITNESS=ws://127.0.0.1:18110
```

For TN10 use `/etc/kcc20/testnet-10.env` and the corresponding ports 17210 and 18210. Set `KCC20_SOCKET` only if the matching node has the filter. Keep each file local and owned by the administrator. For a **new** installation, initialize as the service user with the same settings, then enable the units. The example assumes the account and release already exist.

```sh
cd /opt/kcc20-indexer
sudo install -d -m 0700 -o kcc20 -g kcc20 /var/lib/kcc20
sudo install -m 0644 examples/kcc20@.service examples/kcc20-lookup.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo -u kcc20 env KCC20_HOME=/var/lib/kcc20 \
  KCC20_RPC=ws://127.0.0.1:17110 KCC20_WITNESS=ws://127.0.0.1:18110 \
  /usr/bin/node operator.mjs init mainnet
sudo systemctl enable --now kcc20@mainnet.service
sudo systemctl enable --now kcc20-lookup.service
```

For TN10, repeat the initialization with its two endpoints and `testnet-10`. Enable `kcc20@testnet-10.service`. When moving from a manual install, stop the old processes and retain their original state including keys. Use `run` through systemd without a second initialization.

## Availability and resource limits

- Read the service journal and `node operator.mjs status mainnet` or `node operator.mjs status testnet-10` under the same user and state root. Watch live DAA, last block time, publication sequence and recovery state. Compare to independent network information. A live process alone does not establish synchronization.
- Normal publications are about a minute apart. Before signing, the writer requires a selected tip with at least 12 blue-score depth on both sources, a recent block and a gap of at most 230 DAA on each. Investigate repeated retries or no publication for two minutes. Data queries expire at five minutes.
- A writer below 2,600 MiB available on its state filesystem pauses before the next advance. Set disk alerts well before this floor. Measure growth on your host, including WAL and backups. The database grows with evidence and checkpoints. Old signed export generations rotate after roughly three hours or a 256 MiB budget, retaining the latest two. This is not a database retention limit.
- A failed RPC, unavailable socket or evidence disagreement triggers a bounded delay up to one minute. Check synchronization, version, network, retained range, socket permissions and time. A deep fork or invalid recovery metadata halts the writer. Preserve state and investigate. Never reset the cursor to the newest tip to clear an alert.
- Keep the lookup port on loopback. Publish only the GET routes in [API.md](API.md) behind a TLS reverse proxy with rate and request-size limits. If distributing signed snapshots, copy only the public generation files and latest pointer into a separate static directory. Copy the numbered generation first. Never map a web server to the private state tree. Treat sealed hints as sensitive metadata.

## Witness recovery

With the optional socket filter, `witness-deferred` records the current DAA score, failure category, attempt and next action. The writer closes the failed session before trying again. A second failed direct lookup at the same block changes the read method. An unsupported method skips the first retry. The writer uses only your two configured nodes.

- **Mainnet** requests a bounded sequence of whole blocks from both nodes. The writer saves the recovery mode at the committed hash before reconnecting.
- **Testnet-10** first tries a confirmed V2 window from the first candidate block through the last. It selects whole blocks with up to 3,200 accepted transactions in the local request. The peer response can extend beyond this selection as the chain advances. The writer compares candidate positions, bodies and spent entries. A short or unavailable window or an oversized first block switches to two-source recovery. After a successful window the writer can keep using that method for 15 minutes.
- When the observed Testnet-10 lag exceeds 120 DAA units, the filtered writer uses two-source recovery until it settles. The larger temporary reads can increase bandwidth. Normal filtering resumes automatically.

`witness-resumed` records progress past the affected block. A conflicting response never qualifies as a transport retry. The writer withholds new publications during recovery and still checks both sources before signing. If either node has pruned the checkpoint, supply an independent source that retains it. Keep the checkpoint and signing identity intact.

## Backup, upgrades and restore

1. Gracefully stop the affected writer and lookup process. Leave Kaspa nodes running. Preserve the **whole network directory**, including the database, any sidecars, matching signed exports and both keys, as one consistent backup. Store it encrypted off host. Record the publication digest, sequence, block hash and DAA separately.
2. Before upgrading, retain the previous release and a matching backup. Install the new application files separately. Never put live state inside a source checkout.
3. To restore, keep the current state intact and recover the backup into a separate private directory. Confirm its network, key identity and trusted checkpoint. A stale backup that predates a publicly issued sequence must not sign a competing release. Recover the latest signed state or coordinate a new key and explicit trust reset with consumers first.
4. Resume with `run` against synchronized sources retaining the stored block. Start the lookup service after restoring. If both sources have pruned the checkpoint, obtain a compatible retained source or newer trusted backup. A new independent index has a different coverage boundary and key.

Do not operate two signing writers with the same identity. The server never requires a wallet seed, spend key, exchange credential or Token Depot login.

## Upgrading to 0.2.1

From 0.2.0, the database format, publication keys, node patch and configuration are unchanged. Keep a consistent backup as described above. Install the new code separately. Stop the previous Mainnet writer and resume with `node operator.mjs run mainnet` under the same service account, environment and `KCC20_HOME`. Repeat with `node operator.mjs run testnet-10` for Testnet-10. Keep the nodes running. Never run `init` on an existing index.

Operators on 0.1.x can install 0.2.1 directly using the projection upgrade steps below.

## Upgrading to 0.2.0

1. Keep a consistent backup of each private database, publication directory and signing identity. Preserve the previous software separately.
2. Stop the existing index writer for one network. Install the new package in a separate directory. Leave the node data intact.
3. Start the new writer with the same network, state path, publication path and identity using the existing run command. Skip initialization on an existing ledger.
4. The writer adds private projections in a transaction at the existing block hash and DAA score. It reads the family directory, live outputs for those families and retained launch and spend records by key. It preserves changed prior summaries. No network history download is required. A failed transaction rolls back on that database.
5. Repeat for the second network, then restart the lookup process from the new package. It discovers available projections when opening a network. Signed metrics become available after the next successful publication.
6. Keep the updated schema in subsequent backups. An older writer cannot maintain the new projections. If reverting, stop the writer and preserve both states. Follow the recovery guidance above to avoid publishing conflicting sequences.

A new operator starting after a deployment may lack the launch evidence needed to complete its totals. Older records remain unknown until the corresponding proof is available.
