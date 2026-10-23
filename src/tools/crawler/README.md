# Network crawler

## Running

The network crawler uses optional features and dependencies, which **must** be enabled in order for the binary to compile. These can be enabled by supplying `--features crawler` when running the command. 

The following command will print the command line options for the crawler:

```fish
$ cargo run --release --features crawler --bin crawler -- --help

OPTIONS:
    -c, --crawl-interval <CRAWL_INTERVAL>
            The main crawling loop interval in seconds [default: 5]

    -h, --help
            Print help information

    -r, --rpc-addr <RPC_ADDR>
            If present, start an RPC server at the specified address

    -s, --seed-addrs <SEED_ADDRS>...
            A list of initial standalone IP addresses and/or DNS servers to connect to

    -n, --node-listening-port <NODE_LISTENING_PORT>
            Default port used for connecting to the nodes [default: 8233]

    -V, --version
            Print version information
```

`--seed-addrs` \ `--dns-seed` is the only required argument and needs at least one specified address for it to run.

## Metrics

The crawler collects some data for each node it visits, then aggregates it and compiles related metrics. By default, it will only print and log these on exit (`Ctrl-C`) to a file called `crawler-log.txt`, unless the `--rpc-addr` argument is supplied, in which case these metrics will also be made available to RPC requests.

Fetching metrics from the RPC via `cURL` (piping through [`jq`](https://github.com/stedolan/jq) for prettier output):

```fish
$ curl --data-binary '{"jsonrpc": "2.0", "id":0, "method": "ge
tmetrics", "params": [] }' -H 'content-type: application/json'
 http://127.0.0.1:54321/ | jq .result
```

Reachable counts (`num_good_nodes`, `node_addrs`, `node_info`, and `all_node_reachable`) require both a completed version/verack handshake and a successful same-session Zcash mainnet header challenge. The crawler sends `getheaders` with the pinned mainnet height 3,520,000 parent locator and checkpoint stop hash, verifies exactly the expected header hash and parent, and only then requests and accepts address gossip. Protocol magic, ports, advertised chain heights, and software names do not establish chain identity. Client and protocol breakdowns use this same qualified population.

Each qualified `node_info` entry exports the actual handshake `last_verified_at_ms`, actual header proof `chain_verified_at_ms`, pinned `chain_block_hash`, and versioned `chain_proof` marker. A new connection attempt clears prior chain eligibility; unsolicited or repeated headers cannot refresh it. Proofs expire after one hour, and unanswered challenges time out after 30 seconds. A non-answer remains unverified rather than being labeled a different chain. Initial-sync nodes can decline header requests, and pruning does not remove retained headers.

Qualified gossip is exported separately as `gossip_provenance: "zcash-mainnet-qualified-addr-v1"`, `gossip_edges: [{source, target, observed_at_ms}]`, and `gossip_truncated: boolean`. Each directed edge means that the exact source endpoint advertised the target address after completing the pinned header proof in that same session. It is not a confirmed connection between those endpoints, proof that the target serves Zcash, or evidence that the target is reachable. Only actual local receipt time is used; timestamps supplied inside peer advertisements are ignored. Summaries do not refresh receipt timestamps. A fresh empty edge array with `gossip_truncated: false` is a supported observation with no current qualifying advertisements. At most 40,000 edges are exported, selected by newest actual receipt first and stable source/target endpoint ordering for ties; `gossip_truncated: true` explicitly marks omitted qualifying edges without changing any retained evidence timestamp.

Each source retains at most 1,000 targets, matching the maximum addresses accepted in one protocol frame. Repeated targets refresh their actual receipt time; additional new targets beyond the bound are omitted until stored observations expire or the session resets. Receipts expire after ten minutes, and a source must still have a fresh handshake and proof when exported. Starting a new attempt or invalidating its proof clears its advertisements, preventing old gossip from inheriting a newer session's proof. `gossip_edges` and `node_info` use the same cloned source evidence. The legacy `all_*` adjacency fields remain undirected diagnostics with no qualified advertiser provenance and must not be treated as this contract.

This census measures recently observed reachable endpoints with the pinned mainnet history through height 3,520,000. Known shared-history forks that diverged before this checkpoint fail the challenge; future forks sharing it require a reviewed checkpoint update in both crawler and consumers. It does not establish current tip synchronization, honest behavior, unique physical nodes, Tor onion coverage, or complete network coverage. Historical handshake-only snapshots are incompatible with the new census and must not be used as trend baselines.

The following legacy sample illustrates the RPC shape; its values predate chain-proof qualification and are not current measurements:

```json
{
  "num_known_nodes": 13654,
  "num_good_nodes": 2066,
  "num_known_connections": 1888893,
  "num_versions": 2019,
  "protocol_versions": {
    "170017": 10,
    "170018": 1958,
    "170016": 1,
    "170100": 50
  },
  "user_agents": {
    "/MagicBean:4.0.1/": 1,
    "/MagicBean:5.1.0-rc1/": 2,
    "/MagicBean:5.1.0/": 28,
    "/MagicBean:5.0.2/": 7,
    "/MagicBean:5.2.0/": 2,
    "/MagicBean:6.0.0/": 1957,
    "/MagicBean:5.1.1/": 1,
    "/Zebra:1.0.0-beta.10/": 1,
    "/MagicBean:6.0.0(bitcore)/": 1,
    "/MagicBean:5.0.0/": 19
  },
  "crawler_runtime": {
    "secs": 145,
    "nanos": 298240944
  },
  "density": 0.020101430617415265,
  "degree_centrality_delta": 1178,
  "avg_degree_centrality": 274
}
```
