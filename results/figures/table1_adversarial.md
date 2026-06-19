| Attack Type | Detection Mechanism | Detection Rate | Avg Detection Latency | Recovery Outcome |
|-------------|---------------------|----------------|-----------------------|------------------|
| Drop Attack (Premature abort) | TCP FIN absence | 100.0% | N/A | Ciphertext un-decryptable; S retains Key |
| Replay Attack (Duplicate chunk) | Sequence Index i in HMAC | 100.0% | 1011.00 ms | Corrupted chunk rejected |
| MitM (Packet Injection) | Merkle Audit Path π_i | 100.0% | 1011.00 ms | Chunk rejected & re-requested |
| Key Withholding (Malicious S) | Smart Contract Challenge | 100.0% | 14.50 s | Forced disclosure or Slash collateral |
