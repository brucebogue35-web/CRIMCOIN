<p align="center"><img src="crimcoin/logo.svg" width="220" alt="CRIM COIN logo"></p>

# CRIM COIN (CRIM)

**A kHeavyHash proof-of-work coin for IceRiver KS ASIC miners.** Created by Bruce Bogue, Auckland, New Zealand. Version 2.3.0.

> **Early release.** Tested live with an IceRiver KS0. Since the latest pool update, fewer than 1 in 20 of its shares are rejected.

## Miners

CRIM uses **kHeavyHash** only. It can be mined with the IceRiver KS family: **KS0, KS0 Pro, KS0 Ultra, KS1, KS2, KS3, KS5 and KS7**. Pool port: **3335**.

From version 2.2.0 this is a network rule: nodes refuse any block after genesis that is not kHeavyHash. Scrypt (Antminer L, Mini Doge), Blake3 (IceRiver AL) and SHA512/256d (IceRiver RX0) miners cannot mine CRIM, nor can IceRiver AE or XP0.

## Coin facts

| | |
|---|---|
| Ticker | CRIM |
| Algorithm | kHeavyHash |
| Block time | About 30 seconds |
| Maximum supply | 900,000,000,000,000 CRIM |
| Starting block reward | 213,894,592.74469541 CRIM |
| Halving | Every 2 years |
| Developer fee | 19,050 CRIM plus all network fees, every 120 blocks (about hourly) |
| Developer address | `Sf8wfXeRfLgB6yEXnAEFP94QDDgi22WFuS` (fixed in the genesis block) |
| Pool | PPLNS, 1% fee, 10,000 CRIM minimum payout |
| Licence | MIT |

## Install

1. Download the release ZIP from [GitHub Releases](https://github.com/brucebogue35-web/CRIMCOIN/releases) and extract it (right-click, "Extract All...").
2. Run `00_INSTALL_CRIM.bat`. It installs Python 3.12 if you don't have it (or opens the download page), checks the files are the official signed release, adds desktop shortcuts and opens the wallet manager.
3. Create a wallet. Copy your CRIM address and back up the wallet file.

Prefer to do it yourself? Install [Python 3.10 or newer](https://www.python.org/downloads/) (tick "Add python.exe to PATH") and run `01_WALLET_MANAGER.bat`.

## Start mining

Point your IceRiver KS miner at the pool:

- **Pool URL:** `stratum+tcp://118.82.186.227:3335`

- **Worker:** `<your CRIM address>.rig1`
- **Password:** `x`

Write down your old pool settings before you change them.

## Block explorer and stats

- **Explorer:** http://118.82.186.227:29420/explorer - blocks, transactions, addresses and top holders. Every node has one at `/explorer`.
- **Dashboard:** http://118.82.186.227:29420/
- **Stats API (JSON):** `/api/stats` for the coin and pool (including accepted and rejected shares and a chain-integrity report), and `/api/v1/pools` for the pool endpoint in the format pool-tracking sites such as MiningBoard read.

## Join the network and run a node

Running a node helps CRIM. Your node checks every block against the rules for itself and keeps its own copy of the chain. More nodes mean more independent checks and more copies. You do not need an ASIC to run one.

**Basic node**

1. Install CRIM as above (`00_INSTALL_CRIM.bat`).
2. Run `12_JOIN_NETWORK.bat`, or the "CRIM Join Network" shortcut on your desktop. It connects to the seed node at `http://118.82.186.227:29420` and opens your dashboard.
3. Leave the "CRIM NODE" window open. The height on your dashboard should catch up with the network.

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

The node backs up the blocks, and the pool backs up its balances, to `CRIMCOIN_BACKUPS` every 10 minutes. Wallet files are **not** backed up. Every 1200 blocks the node records a local checkpoint to speed up restarts, and the checkpoints are backed up next to the blocks. The dashboard shows whether the genesis block, the official checkpoints, the local checkpoints and the backup all agree.

## What is new in 2.3.0

- Pool: every worker's accepted, rejected and stale shares are counted and kept after it disconnects; the dashboard shows a reject percentage per miner and a pool hashrate graph.
- Chain safety: a read-only integrity check (genesis, official checkpoints, local checkpoints, backup age) on the dashboard and in `/api/stats`. No consensus rule changed, so existing blocks and wallets are unaffected.
- Program files are covered by the lock (`dist/lock`), as before.

## Tests

Run `09_RUN_TESTS.bat`.

## Not yet available

A separate website, listings on third-party sites and autostart at login.
