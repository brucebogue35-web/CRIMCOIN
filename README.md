# CRIM COIN (CRIM)

**A proof-of-work coin for ASIC miners, with four algorithms.** Created by Bruce Bogue, Auckland, New Zealand. Version 2.1.0.

> **Early release.** So far only an IceRiver KS0 (kHeavyHash) has been tested on the live network. That miner currently gets a high share of rejected shares, although blocks are being found. Scrypt, Blake3 and SHA512/256d have not yet been tested with real miners.

## Algorithms and miners

| Algorithm | Miners | Pool port |
|---|---|---|
| Scrypt | Antminer L-series, Mini Doge and other Scrypt ASICs | 3334 |
| kHeavyHash | IceRiver KS0, KS0 Pro, KS0 Ultra, KS1, KS2, KS3, KS5, KS7 | 3335 |
| Blake3 | IceRiver AL0, AL2 Lite, AL3 | 3336 |
| SHA512/256d | IceRiver RX0 | 3337 |

IceRiver AE (Aleo) and XP0 (XPHash) miners cannot mine CRIM.

## Coin facts

| | |
|---|---|
| Ticker | CRIM |
| Block time | About 30 seconds. Each algorithm has its own difficulty |
| Maximum supply | 900,000,000,000,000 CRIM |
| Starting block reward | 213,894,592.74469541 CRIM |
| Halving | Every 2 years |
| Developer fee | 19,050 CRIM plus all network fees, every 120 blocks (about hourly) |
| Developer address | `Sf8wfXeRfLgB6yEXnAEFP94QDDgi22WFuS` (fixed in the genesis block) |
| Pool | PPLNS, 1% fee, 10,000 CRIM minimum payout |
| Licence | MIT |

## Start mining

You need Windows and [Python 3.10 or newer](https://www.python.org/downloads/) (tick "Add python.exe to PATH").

1. Download the release ZIP and extract it.
2. Run `01_WALLET_MANAGER.bat` to create a wallet. Copy your CRIM address and back up the wallet file.
3. Point your ASIC at the pool:

| Miner | Pool URL |
|---|---|
| Scrypt | `stratum+tcp://118.82.186.227:3334` |
| IceRiver KS | `stratum+tcp://118.82.186.227:3335` |
| IceRiver AL | `stratum+tcp://118.82.186.227:3336` |
| IceRiver RX0 | `stratum+tcp://118.82.186.227:3337` |

- **Worker:** `<your CRIM address>.rig1`
- **Password:** `x`

Write down your old pool settings before you change them.

## Lend hashrate (70 / 30)

Set your miner's password to `loanto=<their CRIM address>`. What your miner earns is then split: **70% to them, 30% to you**. Set the password back to `x` to stop.

## Join the network and run a node

Running a node helps CRIM. Your node checks every block against the rules for itself and keeps its own copy of the chain. More nodes mean more independent checks and more copies. You do not need an ASIC to run one.

**Basic node**

1. Install [Python 3.10 or newer](https://www.python.org/downloads/) and tick "Add python.exe to PATH".
2. Download the release ZIP and extract it.
3. Run `12_JOIN_NETWORK.bat`. It connects to the seed node at `http://118.82.186.227:29420` and opens your dashboard.
4. Leave the "CRIM NODE" window open. The height on your dashboard should catch up with the network.

**Public node (helps more)**

Other nodes can also connect to a public node.

1. In your router, forward TCP port 29420 to your PC.
2. If Windows asks about the firewall, allow Python.
3. Open a command window in the CRIMCOIN folder and run:

```
python crim.py node --public --public-url http://YOUR-PUBLIC-IP:29420 --open
```

This makes your IP address visible to the network.

Do not use `02_START_NODE.bat` or `04_START_EVERYTHING.bat`. Those are for the seed node's own PC.

A node does not stop someone with far more hashrate from rewriting recent blocks. That risk is covered under Security below.

## Check your download

Run `11_CHECK_CODE_SEAL.bat`. It confirms the program files match the ones signed by the developer address above. The node and pool will not start on the main network if a program file has been changed.

## Security: read before mining

- CRIM is a new, small network. Anyone with much more powerful or rented hashrate could take most of the blocks and rewrite recent ones.
- Nodes refuse to replace more than 10 of their own blocks. This limits the damage but does not remove the risk.
- The developer runs the seed node and the public pool.
- Your wallet is your responsibility. A lost wallet file or password cannot be recovered.
- CRIM has no listed price and no promise of value.

## Backups and checkpoints

The node backs up the blocks, and the pool backs up its balances, to `CRIMCOIN_BACKUPS` every 10 minutes. Wallet files are **not** backed up. Every 1200 blocks the node records a local checkpoint to speed up restarts.

## Tests

Run `09_RUN_TESTS.bat`.

## Not yet available

Website, block explorer listing on third-party sites and autostart at login.
