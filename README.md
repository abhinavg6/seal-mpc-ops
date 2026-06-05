# SealMPCOps

**REPL coordinator for [Seal](https://github.com/MystenLabs/seal) MPC committees on Sui.**

A single coordinator-side tool that orchestrates the full lifecycle of a Seal MPC committee — DKG ceremony, on-chain publish/init/register/propose, aggregator deployment, member rotation, and upgrade voting — over plain HTTP, with `--json` output suitable for AI-agent orchestration.

## What it is

Seal is decentralized secrets management on Sui. A Seal MPC committee is a set of operators running key servers that participate in a t-of-n threshold signing protocol; clients request decryption keys via an aggregator that fans requests out to committee members and combines partial responses.

SealMPCOps mirrors the step-by-step flow of the upstream [`seal-committee-cli`](https://github.com/MystenLabs/seal/tree/main/crates/seal-committee-cli) — `publish-and-init`, `genkey-and-register`, `create-message`, `process-all-and-propose`, `approve-upgrade`, etc. — but folds every member-side phase into one coordinator-driven REPL. Instead of each operator running CLI commands by hand and shuffling DKG message files over a side channel, operators run a small long-lived daemon and the coordinator drives the whole ceremony over HTTP.

## What problem it solves

Running a Seal MPC committee with the stock tooling means:

- N operators each running CLI commands manually on their hosts
- Coordinating timing across operators
- Shuffling intermediate state (DKG messages, partial pks) between hosts manually
- No single source of truth for committee state
- No straightforward path to automation

SealMPCOps replaces all of that with one coordinator-side REPL plus one tiny per-operator daemon. The full ceremony is one command. Membership rotations and aggregator updates are one command each. Every command has structured `--json` output, so a higher-level agent can drive the whole thing programmatically.

## Who it's for

- **Application developers** building on Seal who need a working MPC committee without operating low-level key server infrastructure by hand
- **Committee coordinators** running multi-operator committees who want a single source of truth for committee state and a one-shot orchestration command
- **Operators of Seal key servers** who want a minimal-overhead daemon they can deploy and leave running
- **AI agents** that need to provision and manage MPC committees autonomously (`--json` output mode for every command)

## Architecture

```
                                       Sui fullnode (per member, seal_approve dry-runs)
                                                ^
                                                |
client -----> aggregator ---API key---> member key server daemon
                  |                              ^
                  +-- coord_key (admin/reload)   |
                                |                |
                                v                |
                          SealMPCOps coordinator (REPL or --json)
                            holds per-member coord_key + api_key,
                            committee state, ceremony logs.
                                |
                                +--> sui binary  (publish + init_committee
                                                  + upgrade-voting calls)
```

The coordinator only signs its own transactions (the package publish and committee init). Each member daemon signs its own `register` and `propose` transactions with its own Sui wallet — the coordinator never has access to operator private keys. The Seal TS SDK reads the aggregator URL from the on-chain `KeyServer` object created when the committee finalizes.

## Install

```bash
git clone https://github.com/abhinavg6/seal-mpc-ops.git
cd seal-mpc-ops
pip install -e .                  # or:  uv pip install -e '.[dev]'
sealmpcops --help
```

Python ≥ 3.9. For real on-chain work you'll also want:

- **Sui CLI** — for publish + transaction signing
- A Sui wallet with testnet/mainnet gas

## Pre-requisites for member operators

Minimal — five steps, no MPC expertise required:

```bash
# 1. install Python 3.9+ and Sui CLI (one-time)
brew install python sui                                   # or your OS equivalent

# 2. clone + install SealMPCOps
git clone https://github.com/abhinavg6/seal-mpc-ops.git && cd seal-mpc-ops
pip install -e .

# 3. set up a Sui wallet with gas
sui client switch --env testnet
sui client faucet
sui client active-address                                 # capture this -- it's your operator address

# 4. open ONE port for the coordinator (default 9100; lock down via nftables)
sudo nft add table inet filter
sudo nft add chain inet filter input '{ type filter hook input priority 0; policy drop; }'
sudo nft add rule inet filter input tcp dport 9100 ip saddr <coordinator_ip>/32 accept
# (or for iptables: iptables -A INPUT -p tcp --dport 9100 -s <coordinator_ip> -j ACCEPT)
# (or for AWS/GCP: a security-group rule allowing only the coordinator's IP)

# 5. run the daemon (typically under systemd in production)
python -m sealops member \
    --port 9100 \
    --name <your-operator-name> \
    --addr $(sui client active-address) \
    --state-dir /var/lib/sealmpcops/member \
    --coord-key <ck_token-from-coordinator> \
    --api-key   <ak_token-from-coordinator> \
    --sui-fullnode-url $(sui client active-env-rpc 2>/dev/null || echo https://fullnode.testnet.sui.io:443) \
    --sui-config-dir $HOME/.sui/sui_config \
    --sui-active-address $(sui client active-address) \
    --bind 0.0.0.0
```

The operator shares `name`, public `url`, `address` (their Sui address), `coord_key`, `api_key`, `sui_fullnode_url` with the coordinator over a trusted side channel (signed message, password manager, secure email). Their private key never leaves their host.

For production, put nginx or Caddy in front of the daemon for TLS termination + rate limiting.

## How signing is split (no surprises)

| Transaction              | Signed by    | Why                                                                       |
|--------------------------|--------------|---------------------------------------------------------------------------|
| `publish seal_committee` | Coordinator  | Coordinator owns the resulting `UpgradeCap` which `init_committee` consumes |
| `init_committee(...)`    | Coordinator  | Same TX context as publish                                                |
| `register(...)`          | **Operator** | Move contract requires `ctx.sender()` to be in `committee.members`        |
| `propose(...)`           | **Operator** | Same caller-must-be-member check                                          |

Operator gas burn per ceremony: ~0.05 SUI (one register + one propose). One testnet faucet drip (1 SUI) covers many rotations.

## Quickstart — local demo (single machine, ~5 minutes)

```bash
# pre-flight
sui client switch --env testnet
sui client active-address                  # capture; should have ~1.5+ SUI

# drive
sealmpcops
sealmpcops > spawn-members 5               # 5 local member daemons in your ~/.sui keystore
sealmpcops > create-committee --threshold 3 --all --network testnet
sealmpcops > aggregator deploy --committee <cid> --use-for-test
sealmpcops > test-local                    # client -> aggregator -> 3 members -> combined response
sealmpcops > inspect committee <cid>
sealmpcops > exit
```

End state: an on-chain `Committee` object in `Finalized` state, a `KeyServer` object created via `seal::key_server::create_committee_v2`, and a running aggregator serving requests. The Seal TS SDK can target the KeyServer object id directly.

## Quickstart — remote operators

On the coordinator's host:

```bash
sui client switch --env testnet
sui client faucet                          # coordinator only pays for publish + init (~0.2 SUI)

sealmpcops
sealmpcops > config init
sealmpcops > config add-member mysten-prod \
    --url https://keysrv.mysten.io \
    --address 0x<operator_addr> \
    --coord-key ck_<token-from-operator> \
    --api-key   ak_<token-from-operator> \
    --sui-fullnode-url https://fullnode.testnet.sui.io:443
# ... repeat config add-member for each operator

sealmpcops > members                       # confirm all online
sealmpcops > create-committee --threshold 3 --members mysten-prod,bware-prod,chainflow-prod,allnodes-prod,figment-prod --network testnet
sealmpcops > aggregator deploy --committee <cid> --use-for-test
```

Same code paths handle local subprocess and remote HTTP members — the only difference is whether `member.url` is `http://127.0.0.1:9100` or `https://keysrv.mysten.io`.

## Commands

```
Members
  spawn-members N [--fullnode-url URL] [--no-sui] [--no-fund]
                  [--fund-amount <mist>] [--use-addresses 0xa,0xb,...]
  members
  kill-members [name|all]

Committees                           # publish-and-init + Phase A/B/C
  create-committee --threshold T --members a,b,c|--all
                   [--name X] [--network NET] [--off-chain]
  committees
  add-member <cid> <member>          # full rotation: off-chain DKG + on-chain init_rotation/register/propose_for_rotation
  remove-member <cid> <member>       # same; threshold check on continuing members
  rotate <cid> [--threshold T] [--members ...]
  health <cid>
  inspect committee|dkg|events|member|aggregator <target>
  verify-reconstruct <cid>           # DEMO-ONLY: proves DKG math

Aggregators                          # consumer-side fan-out
  aggregator deploy --committee <cid> [--port N] [--name X] [--use-for-test]
  aggregator update <name>           # re-sync committee config + api keys
  aggregator remove <name>
  aggregator list                    # alias: aggregators
  aggregator use-for-test <name>

Sui on-chain
  sui status                         # binary + active env
  sui doctor                         # full readiness check
  sui spawn-localnet                 # sui start --force-regenesis --with-faucet
  sui ensure-seal-repo               # clone/update MystenLabs/seal
  sui publish-committee --committee <cid>
                                     # manual fallback for committees built --off-chain
  sui package-digest                 # for upgrade voting

Upgrade voting                       # mirrors seal-committee-cli 1:1
  upgrade digest    --committee <cid>
  upgrade approve   --committee <cid> --digest 0x...
  upgrade reject    --committee <cid>
  upgrade authorize --committee <cid> --digest 0x...
  upgrade reset     --committee <cid>

Config
  config init | show | path
  config add-member <name> --url ... --address ...
                           [--coord-key ...] [--api-key ...]
                           [--sui-fullnode-url ...]
  config remove-member <name>

Test
  test-local [--aggregator URL] [--committee CID]
                                     # client -> aggregator -> t members; wire-level e2e

Meta
  status
  help | ?
  exit | quit | ^D
  --json (any one-shot)              # structured output for agents
```

Tab completion is context-aware: `inspect <Tab>` lists kinds, `health <Tab>` lists your live committee IDs, `add-member <cid> <Tab>` lists member names, etc.

## Agent-orchestrated MPC committees

Every SealMPCOps command supports `--json` for structured output. Combined with the small per-operator surface area, a higher-level agent can stand up and manage a committee end-to-end:

```
                +-----------------------------------------+
                | AI orchestrator (your agent)            |
                +-----------------------------------------+
                       |                          |
                       v                          v
         +-----------------------+    +--------------------------+
         | Terraform / Pulumi /  |    | sealmpcops --json <cmd>  |
         | Ansible (provision)   |    | (drive the ceremony)     |
         +-----------------------+    +--------------------------+
                       |                          |
                       v                          v
         +-----------------------+    +--------------------------+
         | N operator VMs        |    | testnet / mainnet (Sui)  |
         | running daemons       |    +--------------------------+
         +-----------------------+
```

### Suggested flow

1. **Provision N operator VMs** via Terraform/Pulumi. Each VM gets a Sui binary, Python, a fresh wallet, faucet gas (testnet) or a small SUI transfer (mainnet), and the SealMPCOps package.
2. **Per-VM cloud-init script** (sample below): start the member daemon with `--bind 0.0.0.0` and an inbound firewall rule for the coordinator's IP only.
3. **Generate coord_key + api_key per operator** — the agent does this directly (`secrets.token_urlsafe(24)`) and writes them into each operator's daemon args + the coordinator's `config.toml`.
4. **Drive the coordinator** via `sealmpcops --json create-committee --threshold T --members ...`. Every error / state transition is parseable.
5. **Drive aggregator deployment, test runs, monitoring** through the same JSON interface.

### Terraform sketch (illustrative)

```hcl
resource "aws_instance" "operator" {
  count         = var.operator_count
  ami           = data.aws_ami.ubuntu.id
  instance_type = "t3.small"

  user_data = templatefile("${path.module}/operator-bootstrap.sh", {
    coord_key        = var.coord_keys[count.index]
    api_key          = var.api_keys[count.index]
    coordinator_cidr = var.coordinator_cidr   # /32 of coordinator host
  })

  vpc_security_group_ids = [aws_security_group.operator.id]
}

resource "aws_security_group" "operator" {
  ingress {
    from_port   = 9100
    to_port     = 9100
    protocol    = "tcp"
    cidr_blocks = [var.coordinator_cidr]      # ONLY the coordinator
  }
}
```

`operator-bootstrap.sh` installs sui + python + sealmpcops, creates a wallet, faucets it, and starts the daemon under systemd. The agent collects each instance's public IP + sui address back from terraform outputs and writes the coordinator's `~/.sealops/config.toml` programmatically.

After provisioning, the agent runs (illustrative):

```bash
sealmpcops --json create-committee --threshold $((2*N/3+1)) \
    --members $(jq -r '.[] | .name' operators.json | paste -sd,) \
    --network testnet \
| jq '.onchain_committee_object_id, .onchain_key_server_object_id'
```

— and parses the JSON to capture the committee + key-server object IDs for downstream wiring (DNS, aggregator deployment, monitoring).

## What's real vs. scaffolded vs. toy

**Real** — separate OS processes per member and per aggregator, real HTTP wire protocol with Bearer auth, real 3-phase DKG state machine, real Shamir t-of-n + Joint-Feldman joint randomness over a 256-bit prime field, on-disk share files with `0600` perms, per-member API gateway, aggregator fan-out + combine, automatic aggregator reload on membership change, threshold checks before rotation, real `sui client publish` + `init_committee` + per-member `register` + per-member `propose` against the upstream `seal_committee` Move package — transitions on-chain `Committee` through `Init -> PostDKG -> Finalized`, creates the `KeyServer` object via `seal::key_server::create_committee_v2`, live state queried back via `sui client object`. **Rotations (`add-member`, `remove-member`, `rotate`) are also fully on-chain**: `init_rotation` is signed by a continuing member, every member re-`register`s on the new Committee, every member calls `propose_for_rotation`, and the final call transfers the `KeyServer` (same object id) to the new Committee and destroys the old. JSON output mode throughout.

**Scaffolded** — `sui spawn-localnet`, `sui doctor`, upgrade-voting commands all shell to the user's `sui` binary. The `seal_approve` dry-run that real members would run against their fullnode in `/seal/fetch_partial` is stubbed (the fullnode URL is recorded but not actually called).

**Toy** — share routing in clear via the coordinator (real Pedersen DKG encrypts share-to-recipient + commits via VSS); pubkey aggregation is `sha256(s_i...)` not BLS group ops on `bls12381`; the BLS pks submitted to `register` and `propose` (both fresh and rotation) are the standard BLS12-381 G1/G2 *generator points* (they pass on-chain validation but are not bound to per-member secret shares).

## Network support

| Network    | On-chain ceremony            | Off-chain DKG + aggregator |
|------------|------------------------------|----------------------------|
| testnet    | **fully supported**          | yes                        |
| mainnet    | fully supported (real ops)   | yes                        |
| localnet   | not supported by upstream    | yes (use `--off-chain`)    |
| devnet     | not supported by upstream    | yes (use `--off-chain`)    |

The upstream `seal_committee` Move package depends on `seal` (which only has `Published.toml` entries for testnet/mainnet), and the upstream `seal-committee-cli` itself only supports those two networks (see `Network` enum in `crates/seal-committee-cli/src/types.rs`). SealMPCOps attempts a best-effort localnet workaround but it's not recommended for real demos.

## File layout

```
~/.sealops/                                  # runtime state (per user)
├── config.toml                              # members + aggregators + test settings
├── state.json                               # spawned members, committees, aggregators
├── seal-repo/                               # lazy clone of MystenLabs/seal
├── committees/<cid>/
│   ├── committee.json                       # incl. on-chain ids + api_keys
│   ├── dkg.jsonl                            # ceremony events incl. on-chain tx digests
│   └── events.jsonl                         # operational events
├── local-members/member-<port>/
│   ├── state.json
│   └── share-<cid>-vN.bin                   # 0600, master share
└── aggregators/<agg-name>/
    └── events.jsonl
```

`~/.sealops/` is per-user state — never committed to source. See `.gitignore`.

## License

Apache-2.0.

## Acknowledgements

Built on top of the [Seal](https://github.com/MystenLabs/seal) protocol and tooling by MystenLabs. SealMPCOps mirrors the upstream `seal-committee-cli` ceremony semantics — without the upstream Move sources and the reference CLI, this project couldn't exist.
