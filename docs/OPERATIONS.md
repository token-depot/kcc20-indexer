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

## Memory monitoring

These are optional alert rules for an external Linux monitor. The indexer does not install a monitor or change resource limits. Start with Mainnet, then collect a separate baseline for Testnet-10. Track the node and writer separately. In the systemd examples, `kcc20@mainnet.service` and `kcc20@testnet-10.service` run writers. Find the actual node unit before reading node counters.

Use the unit's `ControlGroup` under `/sys/fs/cgroup`. Sample once per minute. Keep counters for each service invocation separate. For finite limits, report the raw margin (`memory.max − memory.current`) alongside an estimate of the working set. If the limit is `max`, use host headroom and stall measurements instead of a percentage.

Estimate cold file cache in bytes from `memory.stat`. Use the smaller of these three values, subtract `file_dirty` and `file_writeback`, then clamp to zero.

- `inactive_file`
- `file − shmem`
- `memory.current − anon − kernel`

Subtract the estimate from `memory.current` to estimate the working set. Reclaim can take time. Never spend the estimated cache as reserved capacity. If measurements are incomplete, fall back to total usage and flag unavailable measurements.

| Signal | Suggested response |
| --- | --- |
| Working set reaches 85% of the hard limit | Warn. Clear below 80% if other conditions have cleared. |
| Raw margin falls to 64 MiB or less | Warn even if the cache estimate is large. Increase the margin for larger hosts or bursts. |
| `memory.pressure` shows `some avg60` ≥ 1%, `full avg60` ≥ 0.5%, or `some avg10` ≥ 5% | Check stalls against checkpoint progress and available host memory. |
| Usage reaches a finite `memory.high` or the `high` counter increases | Record reclaim activity. Warn when the working set also reaches 85% or pressure crosses the thresholds above. |
| `memory.events` shows a new `max`, `oom` or `oom_kill` event | Escalate immediately. Check the affected process, recent logs and progress, and preserve the host reserve. |

Keep the raw event totals for diagnosis and alert on changes since the last sample. A large lifetime total alone says little about current conditions. See the Linux [cgroup v2 memory controller](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory) and [pressure stall information](https://docs.kernel.org/accounting/psi.html) for the kernel measurements.

## Task monitoring

Check the Mainnet node and writer first, then the Testnet-10 node and writer. A sleeping worker still uses a task slot. For each service, read `pids.current`, `pids.max` and the `max` counter in `pids.events`. Check parent cgroups too. A parent shared with other services can run out of slots first.

1. **Count free slots.** For each finite limit, subtract the total current count from the limit. Use the smallest remaining margin along the service's cgroup path. Keep the host reserve. If all limits are `max`, track growth and host limits without computing a percentage.
2. **Identify idle workers.** At 70% occupancy, inspect only the affected service. For a Kaspa node, count a Tokio worker as likely idle only when its name, sleeping state and wait channel agree, such as an interruptible sleep waiting on a futex or epoll. Use the remaining count as a conservative demand estimate. If details are unavailable, use the total. Never discount sleeping threads when computing free slots.
3. **Warn early.** Suggested starting points for a 576-slot group are 32 or fewer free slots, or growth of at least eight tasks between samples up to three minutes apart while occupancy is at least 80%. Also warn if estimated demand reaches 80% of the limit, clearing that warning below 70%. Size the reserves for your own bursts.
4. **Escalate immediately** at 16 or fewer free slots in that group or any new task creation denial. Compare event counts within the same service invocation. Check parent limits, logs and DAA progress before changing limits. Keep verification enabled and preserve the checkpoint.

For example, 535 occupied slots out of 576 leave **41 free**. Even if 515 threads look idle, only 41 more tasks fit under that limit. See the Linux [PID controller](https://docs.kernel.org/admin-guide/cgroup-v2.html#pid) and [process information](https://docs.kernel.org/filesystems/proc.html).

## Witness recovery

With the optional socket filter, `witness-deferred` records the current DAA score, failure category, attempt and next action. The writer closes the failed session before trying again. A second failed direct lookup at the same block changes the read method. An unsupported method skips the first retry. The writer uses only your two configured nodes.

- **Mainnet** requests a bounded sequence of whole blocks from both nodes. The writer saves the recovery mode at the committed hash before reconnecting.
- **Testnet-10** first tries a confirmed V2 window from the first candidate block through the last. It selects whole blocks with up to 3,200 accepted transactions in the local request. The peer response can extend beyond this selection as the chain advances. The writer compares candidate positions, bodies and spent entries. A short or unavailable window or an oversized first block switches to two-source recovery. After a successful window the writer can keep using that method for 15 minutes.

On **both networks**, the filtered writer switches to bounded two-source recovery when the observed source DAA minus the committed DAA reaches **120 or more**. The `catch-up` log records the gap and the starting checkpoint's DAA. The writer keeps the block hash and recovery bounds, then continues from that cursor. If a filtered page makes no progress, the next pass refreshes the head observation.

Temporary recovery reads can increase bandwidth. A smaller gap alone does not end recovery. After the sources confirm the selected path and recovery settles, filtering resumes automatically. The 120 DAA trigger controls the read method. The existing confirmation depth, freshness and publication checks still apply. Standard wRPC installations already read from both sources and need no socket configuration change.

`witness-resumed` records progress past the affected block. A conflicting response never qualifies as a transport retry. The writer withholds new publications during recovery and still checks both sources before signing. If either node has pruned the checkpoint, supply an independent source that retains it. Keep the checkpoint and signing identity intact.

## Backup, upgrades and restore

1. Gracefully stop the affected writer and lookup process. Leave Kaspa nodes running. Preserve the **whole network directory**, including the database, any sidecars, matching signed exports and both keys, as one consistent backup. Store it encrypted off host. Record the publication digest, sequence, block hash and DAA separately.
2. Before upgrading, retain the previous release and a matching backup. Install the new application files separately. Never put live state inside a source checkout.
3. To restore, keep the current state intact and recover the backup into a separate private directory. Confirm its network, key identity and trusted checkpoint. A stale backup that predates a publicly issued sequence must not sign a competing release. Recover the latest signed state or coordinate a new key and explicit trust reset with consumers first.
4. Resume with `run` against synchronized sources retaining the stored block. Start the lookup service after restoring. If both sources have pruned the checkpoint, obtain a compatible retained source or newer trusted backup. A new independent index has a different coverage boundary and key.

Do not operate two signing writers with the same identity. The server never requires a wallet seed, spend key, exchange credential or Token Depot login.

## Upgrading to 0.2.2

From **0.2.0 or 0.2.1**, keep your databases, signing keys, published files, node patch and per-network settings. No schema migration or history rescan is required. Keep your Kaspa nodes running. **Never run `init` on an existing index.**

1. Preserve a consistent backup as described above. Install [v0.2.2](https://github.com/token-depot/kcc20-indexer/releases/tag/v0.2.2) separately from the old release and the state directory.
2. **Mainnet first.** Stop the previous Mainnet writer. Use the same service account, `KCC20_HOME`, source endpoints and optional socket. From the new release, resume with `node operator.mjs run mainnet`. For systemd, point the service at the new release and start it through the manager. Use only one writer.
3. **Testnet-10.** If you run this network, repeat with its own settings and `node operator.mjs run testnet-10`. Skip any network you do not operate.
4. Resume the shared lookup service if you stopped it for backup. Keep signed exports and keys together with the latest ledger. See [witness recovery](#witness-recovery) if a source no longer retains the saved block.

Operators on 0.1.x can install 0.2.2 directly using the projection upgrade steps below.

## Upgrading to 0.2.0

1. Keep a consistent backup of each private database, publication directory and signing identity. Preserve the previous software separately.
2. Stop the existing index writer for one network. Install the new package in a separate directory. Leave the node data intact.
3. Start the new writer with the same network, state path, publication path and identity using the existing run command. Skip initialization on an existing ledger.
4. The writer adds private projections in a transaction at the existing block hash and DAA score. It reads the family directory, live outputs for those families and retained launch and spend records by key. It preserves changed prior summaries. No network history download is required. A failed transaction rolls back on that database.
5. Repeat for the second network, then restart the lookup process from the new package. It discovers available projections when opening a network. Signed metrics become available after the next successful publication.
6. Keep the updated schema in subsequent backups. An older writer cannot maintain the new projections. If reverting, stop the writer and preserve both states. Follow the recovery guidance above to avoid publishing conflicting sequences.

A new operator starting after a deployment may lack the launch evidence needed to complete its totals. Older records remain unknown until the corresponding proof is available.
