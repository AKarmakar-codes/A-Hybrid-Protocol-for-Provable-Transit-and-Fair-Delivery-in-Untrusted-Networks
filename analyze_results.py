import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import os

# Create output directory for figures
os.makedirs('scratch/hybrid-crypto/results/figures', exist_ok=True)

print("=== Analyzing Results ===")

# --- Experiment 1: Router Memory vs File Size ---
if os.path.exists('scratch/hybrid-crypto/results/exp1.csv'):
    df1 = pd.read_csv('scratch/hybrid-crypto/results/exp1.csv', names=['trial', 'numChunks', 'protocol_mem', 'naive_mem'])
    
    # Aggregate over trials
    agg1 = df1.groupby('numChunks').agg(['mean', 'std']).reset_index()
    
    chunks = agg1['numChunks']
    # 4096 bytes per chunk
    file_size_mb = (chunks * 4096) / (1024 * 1024)
    
    prot_mean = agg1['protocol_mem']['mean']
    prot_std = agg1['protocol_mem']['std']
    naive_mean = agg1['naive_mem']['mean']
    naive_std = agg1['naive_mem']['std']
    
    plt.figure(figsize=(8, 5))
    plt.plot(file_size_mb, prot_mean, marker='o', linewidth=2, label='Hybrid Protocol (O(1) Accumulator)')
    plt.fill_between(file_size_mb, prot_mean - prot_std, prot_mean + prot_std, alpha=0.2)
    
    plt.plot(file_size_mb, naive_mean, marker='s', linestyle='--', linewidth=2, label='Naive Protocol (O(n) State)')
    plt.fill_between(file_size_mb, naive_mean - naive_std, naive_mean + naive_std, alpha=0.2)
    
    plt.xscale('log')
    plt.yscale('log')
    plt.xlabel('Payload Size (MB)')
    plt.ylabel('Peak Router Memory (Bytes)')
    plt.title('Figure 1: Router Memory Footprint vs Payload Size')
    plt.grid(True, which="both", ls="--", alpha=0.5)
    plt.legend()
    plt.tight_layout()
    plt.savefig('scratch/hybrid-crypto/results/figures/fig1_memory.png', dpi=300)
    print("Generated Figure 1.")

# --- Experiment 2: Per-Packet Latency ---
if os.path.exists('scratch/hybrid-crypto/results/exp2.csv'):
    df2 = pd.read_csv('scratch/hybrid-crypto/results/exp2.csv', names=['trial', 'numChunks', 'chunkSize', 'scheme', 'latency_us'])
    
    # 2a: Fix n=1000, vary chunk size
    df2a = df2[df2['numChunks'] == 1000]
    if not df2a.empty:
        agg2a = df2a.groupby(['chunkSize', 'scheme'])['latency_us'].agg(['mean', 'std']).reset_index()
        
        plt.figure(figsize=(8, 5))
        for scheme in ['hmac', 'merkle', 'ecdsa']:
            data = agg2a[agg2a['scheme'] == scheme]
            if not data.empty:
                plt.errorbar(data['chunkSize'], data['mean'], yerr=data['std'], marker='o', capsize=5, label=scheme.upper(), linewidth=2)
        
        plt.xlabel('Chunk Size (Bytes)')
        plt.ylabel('Per-Packet Verification Latency (\u03bcs)')
        plt.title('Figure 2a: Verification Latency vs Chunk Size')
        plt.grid(True, ls="--", alpha=0.5)
        plt.legend()
        plt.tight_layout()
        plt.savefig('scratch/hybrid-crypto/results/figures/fig2a_latency_vs_chunk.png', dpi=300)
        print("Generated Figure 2a.")

    # 2b: Fix chunk=4096, vary n
    df2b = df2[df2['chunkSize'] == 4096]
    if not df2b.empty:
        agg2b = df2b.groupby(['numChunks', 'scheme'])['latency_us'].agg(['mean']).reset_index()
        
        plt.figure(figsize=(8, 5))
        for scheme in ['hmac', 'merkle', 'ecdsa']:
            data = agg2b[agg2b['scheme'] == scheme]
            if not data.empty:
                # Latency per packet
                avg_lat_us = data['mean'].values
                # Packets per second = 1,000,000 / latency_us
                # Throughput (Gbps) = (pps * 4096 * 8) / 10^9
                pps = 1000000.0 / avg_lat_us
                throughput_gbps = (pps * 4096 * 8) / 1e9
                # Cap at link capacity 10 Gbps
                throughput_gbps = np.minimum(throughput_gbps, 10.0)
                
                plt.plot(data['numChunks'], throughput_gbps, marker='o', label=scheme.upper(), linewidth=2)
        
        plt.axhline(y=10.0, color='r', linestyle='--', label='Link Capacity (10 Gbps)')
        plt.xscale('log')
        plt.xlabel('Number of Chunks (n)')
        plt.ylabel('Theoretical Max Router Throughput (Gbps)')
        plt.title('Figure 2b: Aggregate Throughput vs Payload Scale')
        plt.grid(True, ls="--", alpha=0.5)
        plt.legend()
        plt.tight_layout()
        plt.savefig('scratch/hybrid-crypto/results/figures/fig2b_throughput.png', dpi=300)
        print("Generated Figure 2b.")

# --- Experiment 4: Adversarial Scenarios ---
if os.path.exists('scratch/hybrid-crypto/results/exp4.csv'):
    df4 = pd.read_csv('scratch/hybrid-crypto/results/exp4.csv', names=['trial', 'attackType', 'detected', 'latency_ms'])
    
    summary = []
    
    # 1: Drop
    d1 = df4[df4['attackType'] == 1]
    if not d1.empty:
        summary.append(['Drop Attack (Premature abort)', 'TCP FIN absence', f"{d1['detected'].mean()*100:.1f}%", 'N/A', 'Ciphertext un-decryptable; S retains Key'])
        
    # 2: Replay
    d2 = df4[df4['attackType'] == 2]
    if not d2.empty:
        summary.append(['Replay Attack (Duplicate chunk)', 'Sequence Index i in HMAC', f"{d2['detected'].mean()*100:.1f}%", f"{d2['latency_ms'].mean():.2f} ms", 'Corrupted chunk rejected'])

    # 3: MitM
    d3 = df4[df4['attackType'] == 3]
    if not d3.empty:
        summary.append(['MitM (Packet Injection)', 'Merkle Audit Path \u03c0_i', f"{d3['detected'].mean()*100:.1f}%", f"{d3['latency_ms'].mean():.2f} ms", 'Chunk rejected & re-requested'])

    # 4: Withhold
    d4 = df4[df4['attackType'] == 4]
    if not d4.empty:
        summary.append(['Key Withholding (Malicious S)', 'Smart Contract Challenge', f"{d4['detected'].mean()*100:.1f}%", f"{d4['latency_ms'].mean()/1000:.2f} s", 'Forced disclosure or Slash collateral'])

    # Write Table 1
    with open('scratch/hybrid-crypto/results/figures/table1_adversarial.md', 'w') as f:
        f.write("| Attack Type | Detection Mechanism | Detection Rate | Avg Detection Latency | Recovery Outcome |\n")
        f.write("|-------------|---------------------|----------------|-----------------------|------------------|\n")
        for row in summary:
            f.write(f"| {row[0]} | {row[1]} | {row[2]} | {row[3]} | {row[4]} |\n")
    print("Generated Table 1.")

print("Analysis complete. Check scratch/hybrid-crypto/results/figures/")
