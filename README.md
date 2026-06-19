# Hybrid Cryptographic Protocol for Proof of Transit and Delivery

An NS-3 simulation suite implementing and evaluating a four-phase hybrid cryptographic protocol that provides non-repudiable, line-rate Proof of Transit and Proof of Delivery for high-throughput data transfers over untrusted networks.

This module accompanies the research paper:
> **"A Hybrid Protocol for Provable Transit and Fair Delivery in Untrusted Networks"**  
> Agnibh Karmakar, Puneet Bakshi, Pradyumna, Aarnav Pipasania  
> BITS Pilani · C-DAC

---

## Table of Contents

- [Overview](#overview)
- [Directory Structure](#directory-structure)
- [Dependencies](#dependencies)
- [Building](#building)
- [Protocol Description](#protocol-description)
- [Running Experiments](#running-experiments)
  - [Experiment 1 — Router Memory Scalability](#experiment-1--router-memory-scalability)
  - [Experiment 2 — Per-Packet Verification Latency](#experiment-2--per-packet-verification-latency)
  - [Experiment 4 — Adversarial Scenario Battery](#experiment-4--adversarial-scenario-battery)
- [Analysing Results](#analysing-results)
- [Command-Line Reference](#command-line-reference)
- [Topology](#topology)
- [Key Results Summary](#key-results-summary)

---

## Overview

The protocol decouples the cryptographic settlement layer from the high-throughput transport layer across four phases:

1. **Pre-Computation & Commitment** — Sender builds a binary Merkle tree over the encrypted payload. Destination signs a commitment to the Merkle root before any data is sent.
2. **Line-Rate Transit** — Chunks are tagged with HMAC-SHA256 stamps. The intermediate Router verifies each tag and folds it into a 32-byte running accumulator, maintaining **O(1) memory regardless of payload size**.
3. **Optimistic Fair Exchange** — Destination signs a delivery receipt; Sender returns the decryption key directly. The blockchain is not involved under honest conditions.
4. **Smart Contract Dispute Fallback** — If the Sender withholds the key, the Destination escalates to an on-chain challenge. The Ledger node models blockchain confirmation delay as a Gaussian random variable (μ=12 s, σ=3 s).

---

## Directory Structure

```
scratch/hybrid-crypto/
├── hybrid-crypto-protocol.cc   # Main NS-3 simulation (all experiments)
├── CMakeLists.txt              # Build configuration (links OpenSSL::Crypto)
├── run_experiments.sh          # Bash orchestration script (30 trials per config)
├── analyze_results.py          # Python analysis & figure generation
├── README.md                   # This file
└── results/
    ├── exp1.csv                # Experiment 1 raw output
    ├── exp2.csv                # Experiment 2 raw output
    ├── exp4.csv                # Experiment 4 raw output
    └── figures/
        ├── fig1_memory.png         # Figure 1 — Router memory vs payload size
        ├── fig2a_latency_vs_chunk.png  # Figure 2a — Latency vs chunk size
        ├── fig2b_throughput.png    # Figure 2b — Throughput ceiling vs n
        └── table1_adversarial.md   # Table 1 — Adversarial scenario summary
```

---

## Dependencies

| Dependency | Version Tested | Purpose |
| :--- | :--- | :--- |
| **NS-3** | 3.45 | Discrete-event network simulation |
| **OpenSSL** | 3.0.13 | SHA-256, HMAC-SHA256, ECDSA (prime256v1) |
| **Python** | 3.12 | Result analysis and plotting |
| **pandas** | 3.0+ | CSV aggregation |
| **matplotlib** | 3.11+ | Figure generation |

Install Python dependencies into the NS-3 virtual environment:
```bash
/path/to/ns-allinone-3.45/ns3-env/bin/pip install pandas matplotlib
```

---

## Building

From the **NS-3 root** (`ns-allinone-3.45/ns-3.45/`):

```bash
./ns3 build
```

The CMakeLists.txt already links `OpenSSL::Crypto`. Confirm OpenSSL is installed on your system:
```bash
openssl version   # should report 3.x
```

---

## Protocol Description

### Network Topology

```
  [Sender S] ——10Gbps/1ms—— [Router R] ——10Gbps/1ms—— [Destination D]
       |                                                      |
    1Gbps/10ms                                          1Gbps/10ms
       |                                                      |
       +——————————————— [Ledger L] ——————————————————————+
```

### Cryptographic Primitives

| Primitive | Algorithm | Key Size |
| :--- | :--- | :--- |
| Hash H(·) | SHA-256 | 256-bit |
| Per-packet MAC | HMAC-SHA256 | 256-bit |
| Asymmetric signature | ECDSA prime256v1 | 256-bit |
| Payload commitment | Binary Merkle Tree | — |

### Packet Flow (Happy Path)

```
S → D : SETUP  { hC, RC }
D → S : SETUP_ACK { σ_Setup = ECDSA_sign(skD, hC ∥ RC) }
S → R : CHUNK_i  { i, C_i, τ_i=HMAC(K_SR, C_i ∥ i), π_i }   × n
S → R : FIN
R → D : CHUNK_i  { i, C_i, π_i }   (forwarded after HMAC verification)
R → D : FIN { σ_Transit = ECDSA_sign(skR, A_n) }
D → S : RECEIPT { ReceiptD = ECDSA_sign(skD, hC ∥ "DELIVERED") }
S → D : KEY { K }
```

---

## Running Experiments

Create the results directory, then run all experiments:

```bash
mkdir -p scratch/hybrid-crypto/results/figures
chmod +x scratch/hybrid-crypto/run_experiments.sh
./scratch/hybrid-crypto/run_experiments.sh
```

This runs all three experiments end-to-end with 30 independent trials per configuration. Expected runtime: **~5–8 minutes** on a modern laptop.

### Experiment 1 — Router Memory Scalability

**Claim validated:** Router memory is O(1) regardless of payload size.

```bash
# Single trial example
./ns3 run "scratch/hybrid-crypto/hybrid-crypto-protocol \
  --experiment=1 --numChunks=10000 --chunkSize=4096 --trial=1"
```

**CSV output** (`results/exp1.csv`): `trial, numChunks, protocol_memory_bytes, naive_memory_bytes`

The protocol column is always **32 bytes**. The naive column grows as `numChunks × 32`.

### Experiment 2 — Per-Packet Verification Latency

**Claim validated:** HMAC is fastest at ≤4 KB chunks; latency ordering reverses at large chunks.

#### Sweep 1 — Vary chunk size (fix n=1000)
```bash
for scheme in hmac merkle ecdsa; do
  for size in 512 1024 4096 16384; do
    ./ns3 run "scratch/hybrid-crypto/hybrid-crypto-protocol \
      --experiment=2 --numChunks=1000 --chunkSize=$size --scheme=$scheme --trial=1"
  done
done
```

#### Sweep 2 — Vary n (fix chunk=4096)
```bash
for scheme in hmac merkle ecdsa; do
  for n in 10 100 1000 10000; do
    ./ns3 run "scratch/hybrid-crypto/hybrid-crypto-protocol \
      --experiment=2 --numChunks=$n --chunkSize=4096 --scheme=$scheme --trial=1"
  done
done
```

**CSV output** (`results/exp2.csv`): `trial, numChunks, chunkSize, scheme, latency_us`

### Experiment 4 — Adversarial Scenario Battery

**Claim validated:** 100% detection rate across all four attack vectors.

| `--attackType` | Attack Simulated | Detection Layer |
| :---: | :--- | :--- |
| `1` | **Drop Attack** — D aborts transfer at fraction `--dropFraction` | TCP FIN absence |
| `2` | **Replay Attack** — chunk *i* replayed as chunk *j* | Sequence index in HMAC tag |
| `3` | **MitM / Injection** — payload bytes corrupted | Merkle audit path at D |
| `4` | **Key Withholding** — S withholds K after receipt | Smart contract challenge |

```bash
# Drop attack at 75% completion
./ns3 run "scratch/hybrid-crypto/hybrid-crypto-protocol \
  --experiment=4 --numChunks=1000 --attackType=1 --dropFraction=0.75 --trial=1"

# Key withholding (triggers Gaussian blockchain delay)
./ns3 run "scratch/hybrid-crypto/hybrid-crypto-protocol \
  --experiment=4 --numChunks=1000 --attackType=4 --trial=1"
```

**CSV output** (`results/exp4.csv`): `trial, attackType, detected (0/1), latency_ms`

---

## Analysing Results

After running the experiments, generate all figures and tables:

```bash
/path/to/ns3-env/bin/python scratch/hybrid-crypto/analyze_results.py
```

Figures are saved to `results/figures/`:

| File | Description |
| :--- | :--- |
| `fig1_memory.png` | Log-log plot of router state (proposed vs naive) vs payload size |
| `fig2a_latency_vs_chunk.png` | Per-packet verification latency (μs) vs chunk size for all 3 schemes |
| `fig2b_throughput.png` | Crypto-bounded throughput ceiling (Gbps) vs n for all 3 schemes |
| `table1_adversarial.md` | Markdown table of adversarial scenario results |

---

## Command-Line Reference

| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--experiment` | int | `0` | Experiment mode: `1`, `2`, or `4` |
| `--numChunks` | uint | `10` | Number of payload chunks |
| `--chunkSize` | uint | `4096` | Bytes per chunk |
| `--scheme` | string | `"hmac"` | Verification scheme: `hmac`, `merkle`, `ecdsa` |
| `--attackType` | uint | `0` | Attack: `1`=Drop, `2`=Replay, `3`=MitM, `4`=Withhold |
| `--dropFraction` | double | `0.0` | Fraction of chunks before drop (Exp 4, attack 1) |
| `--trial` | uint | `1` | Trial number (used as RNG seed offset) |
| `--RngRun` | uint | `1` | NS-3 RNG run seed |

---

## Key Results Summary

| Experiment | Metric | Result |
| :--- | :--- | :--- |
| **Memory (Exp 1)** | Router state at n=10,000 chunks | **32 B** (proposed) vs 320,000 B (naive) |
| **Latency (Exp 2a)** | HMAC at 4 KB chunk | **11.95 ± 2.5 μs** |
| **Latency (Exp 2a)** | HMAC advantage boundary | Reverses at **b ≥ 16 KB** |
| **Throughput (Exp 2b)** | HMAC ceiling at 4 KB | **2.2–2.9 Gbps** (commodity CPU) |
| **Security (Exp 4)** | Detection rate, all attacks | **100%** across 30 trials |
| **Dispute latency (Exp 4)** | Key Withholding resolution | **14.50 ± 3.16 s** |

> **Note on throughput figures:** The throughput ceiling reflects per-packet crypto latency on a commodity Intel i5-12500H. Production line-rate routers with hardware-accelerated SHA/AES pipelines would achieve substantially higher values; the relative ordering of schemes (HMAC > ECDSA > Merkle) is hardware-agnostic.
