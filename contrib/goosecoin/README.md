# Merged mining GooseCoin with WATTx

One RandomX hash can win a GooseCoin block, a WATTx block, or both. GooseCoin needs no
rule change: its block header has a 32-byte `miner` field that may be any address as long
as the block's split section names who is paid. The stratum puts the WATTx commitment in
`miner` and the miners' own GooseCoin addresses in the split.

GooseCoin pays its miners 20% of each block reward; the rest goes to its goose pool and
science vault. That is GooseCoin's rule for every miner.

## Activation

WATTx nodes accept GooseCoin proofs from `Consensus::Params::nAuxPowForkHeight`, together with
HelpTheHomeless (X25X) proofs. This is a hard fork: older nodes reject such blocks, so every
node must run this version before that height. Testnet has no height yet; regtest starts at 1.

Regtest accepts proofs of `goosecoin-main-rehearsal`; every other network those of
`goosecoin-main` (the network's name is part of the RandomX key).

## 1. goosenode

The stock node has no block-template call. The patch adds two, `/local/template` and
`/local/submit`, open to its own machine only and only with the node's token. It changes no
chain rule. It was made against tag `goosecoin-wallet-1.0.3`.

    git clone -b goosecoin-wallet-1.0.3 --recurse-submodules https://github.com/plzgib/goosecoin
    cd goosecoin && git apply /path/to/goosenode-local-template.patch
    cd node && cargo build --release -p goose-node -p goose-wallet

    # the pool's address: the "hex" value
    target/release/goosewallet --file pool.key --net goosecoin-main new

    target/release/goosenode --net goosecoin-main --data ~/.goosenode \
        --peer https://seeds.plzgib.info --peer https://seeds.gary.is

goosenode must run on the same machine as `wattxd`. It gives no templates until it is synced.

## 2. Stratum

Add this to the `parent_chains` of `startmultimergedstratum`:

    {"name": "goosecoin", "algo": "gooserx", "host": "127.0.0.1", "port": 8475,
     "password": "<contents of ~/.goosenode/local-token>",
     "address": "<pool address, 64 hex digits>",
     "chain_id": 22356, "share_difficulty": 5000}

`chain_id` must be 22356. Ports are handed out in a fixed order: GooseCoin comes after the
seven older lanes and moves none of them; HelpTheHomeless comes after GooseCoin. `getmergeminingdashboard` shows the port.

Each GooseCoin block pays the miners' own addresses directly, by share count, with no pool
fee. As in GooseCoin's own pool:

- The last eight blocks' worth of shares count (at least 512, at most 100,000 shares).
- At most 1,024 addresses are paid in a block, and at most 16 that the chain has never seen;
  other newcomers wait for a later block.
- A share for a height that is already mined does not count.

The pool's `address` is paid only when no share is counted yet, such as just after wattxd
restarts (the share list is not saved), or if goosenode refuses the split. Being in the split is
also what books a miner's Kessler@Home science credit, if they linked their address.

The WATTx reward is split among the miners by their share of the parent's network hashrate; what a
miner has above the cap (50% of that network by default) goes to the pool.

## 3. Miner

Stock XMRig cannot mine GooseCoin (8-byte nonce at byte 186, big-endian comparison).

    g++ -std=c++20 -O2 -I src/randomx/src contrib/goosecoin/goose_miner.cpp \
        -o goose_miner build/src/randomx/librandomx.a -lpthread
    ./goose_miner HOST PORT GOOSE_ADDRESS+WATTX_ADDRESS.WORKER [THREADS] [--light]

`GOOSE_ADDRESS` is a `goose1...` address or its 64 hex digits; a login without a valid one,
or without a valid WATTx address, is refused.

The protocol is XMRig's `login` / `job` / `submit`. Jobs add `nonce_offset`, `nonce_size`
and `share_target` (64 hex digits, big-endian); a hash is a share when, read as a big-endian
number, it is at most `share_target`. `submit` sends the nonce as its 8 header bytes in hex.
