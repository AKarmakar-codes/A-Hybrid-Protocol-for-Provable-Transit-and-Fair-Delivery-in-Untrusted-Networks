#!/bin/bash
# run_experiments.sh
# Run Experiments 1, 2, and 4

# Navigate to the ns-3 root directory (assuming the script is in scratch/hybrid-crypto)


echo "Building the simulation..."
./ns3 build

mkdir -p scratch/hybrid-crypto/results
rm -f scratch/hybrid-crypto/results/exp*.csv

TRIALS=30
EXECUTABLE="scratch/hybrid-crypto/hybrid-crypto-protocol"

echo "=== Running Experiment 1: Router Memory vs File Size ==="
# Fix chunkSize=4096. Vary n from 10 to 100000 (log scaleish).
for n in 10 100 1000 10000; do
    echo "  Exp 1: n=$n chunks (30 trials)"
    for trial in $(seq 1 $TRIALS); do
        ./ns3 run "$EXECUTABLE --experiment=1 --numChunks=$n --chunkSize=4096 --trial=$trial --RngRun=$trial" >/dev/null 2>&1
    echo -n "."
    done
    echo ""
done

echo "=== Running Experiment 2: Per-Packet Latency Verification ==="
# Sweep 1: fix n=1000, vary chunk size
for size in 512 1024 4096 16384 65536; do
    echo "  Exp 2a: chunkSize=$size bytes (30 trials)"
    for scheme in "hmac" "merkle" "ecdsa"; do
        for trial in $(seq 1 $TRIALS); do
            ./ns3 run "$EXECUTABLE --experiment=2 --numChunks=1000 --chunkSize=$size --scheme=$scheme --trial=$trial --RngRun=$trial" >/dev/null 2>&1
        done
    done
done

# Sweep 2: fix chunk=4096, vary n
for n in 10 100 1000 10000; do
    echo "  Exp 2b: n=$n chunks (30 trials)"
    for scheme in "hmac" "merkle" "ecdsa"; do
        for trial in $(seq 1 $TRIALS); do
            ./ns3 run "$EXECUTABLE --experiment=2 --numChunks=$n --chunkSize=4096 --scheme=$scheme --trial=$trial --RngRun=$trial" >/dev/null 2>&1
        done
    done
done

echo "=== Running Experiment 4: Adversarial Scenarios ==="
# n=1000, chunk=4096
# 1=Drop, 2=Replay, 3=MitM, 4=Withhold
for attack in 1 2 3 4; do
    echo "  Exp 4: attackType=$attack (30 trials)"
    
    if [ "$attack" -eq 1 ]; then
        # Sweep drop fraction
        for drop in 0.25 0.50 0.75 0.90 0.99; do
            for trial in $(seq 1 $TRIALS); do
                ./ns3 run "$EXECUTABLE --experiment=4 --numChunks=1000 --chunkSize=4096 --attackType=1 --dropFraction=$drop --trial=$trial --RngRun=$trial" >/dev/null 2>&1
            done
        done
    else
        for trial in $(seq 1 $TRIALS); do
            ./ns3 run "$EXECUTABLE --experiment=4 --numChunks=1000 --chunkSize=4096 --attackType=$attack --trial=$trial --RngRun=$trial" >/dev/null 2>&1
        done
    fi
done

echo "All simulations completed."
