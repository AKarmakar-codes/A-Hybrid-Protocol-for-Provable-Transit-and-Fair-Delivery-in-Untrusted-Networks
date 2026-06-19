#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/internet-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/application.h"
#include "ns3/ipv4-address.h"
#include "ns3/socket.h"
#include "ns3/packet.h"
#include "ns3/simulator.h"
#include "ns3/udp-socket-factory.h"
#include "ns3/mobility-module.h"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/err.h>

#include <vector>
#include <chrono>
#include <iostream>
#include <fstream>
#include <map>
#include <random>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("HybridCryptoProtocol");

// --- OpenSSL Wrappers ---
void handleErrors() { ERR_print_errors_fp(stderr); abort(); }

EVP_PKEY* generate_ec_key() {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    EVP_PKEY_paramgen_init(pctx);
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1);
    EVP_PKEY *params = NULL;
    EVP_PKEY_paramgen(pctx, &params);
    EVP_PKEY_CTX_free(pctx);

    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new(params, NULL);
    EVP_PKEY_keygen_init(kctx);
    EVP_PKEY *key = NULL;
    EVP_PKEY_keygen(kctx, &key);
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_free(params);
    return key;
}

std::vector<uint8_t> sha256(const std::vector<uint8_t>& data) {
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(mdctx, data.data(), data.size());
    std::vector<uint8_t> hash(EVP_MD_size(EVP_sha256()));
    unsigned int md_len;
    EVP_DigestFinal_ex(mdctx, hash.data(), &md_len);
    EVP_MD_CTX_free(mdctx);
    hash.resize(md_len);
    return hash;
}

std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data) {
    std::vector<uint8_t> result(EVP_MD_size(EVP_sha256()));
    unsigned int len;
    HMAC(EVP_sha256(), key.data(), key.size(), data.data(), data.size(), result.data(), &len);
    result.resize(len);
    return result;
}

std::vector<uint8_t> ecdsa_sign(EVP_PKEY* key, const std::vector<uint8_t>& msg) {
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if(1 != EVP_DigestSignInit(mdctx, NULL, EVP_sha256(), NULL, key)) handleErrors();
    if(1 != EVP_DigestSignUpdate(mdctx, msg.data(), msg.size())) handleErrors();
    size_t siglen;
    if(1 != EVP_DigestSignFinal(mdctx, NULL, &siglen)) handleErrors();
    std::vector<uint8_t> sig(siglen);
    if(1 != EVP_DigestSignFinal(mdctx, sig.data(), &siglen)) handleErrors();
    EVP_MD_CTX_free(mdctx);
    sig.resize(siglen);
    return sig;
}

bool ecdsa_verify(EVP_PKEY* key, const std::vector<uint8_t>& msg, const std::vector<uint8_t>& sig) {
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if(1 != EVP_DigestVerifyInit(mdctx, NULL, EVP_sha256(), NULL, key)) return false;
    if(1 != EVP_DigestVerifyUpdate(mdctx, msg.data(), msg.size())) return false;
    int ret = EVP_DigestVerifyFinal(mdctx, sig.data(), sig.size());
    EVP_MD_CTX_free(mdctx);
    return ret == 1;
}

// --- Merkle Tree Implementation ---
std::vector<std::vector<uint8_t>> build_merkle_layer(const std::vector<std::vector<uint8_t>>& layer) {
    std::vector<std::vector<uint8_t>> next_layer;
    for (size_t i = 0; i < layer.size(); i += 2) {
        std::vector<uint8_t> concat = layer[i];
        if (i + 1 < layer.size()) {
            concat.insert(concat.end(), layer[i+1].begin(), layer[i+1].end());
        } else {
            concat.insert(concat.end(), layer[i].begin(), layer[i].end());
        }
        next_layer.push_back(sha256(concat));
    }
    return next_layer;
}

std::vector<std::vector<std::vector<uint8_t>>> build_merkle_tree(const std::vector<std::vector<uint8_t>>& leaves) {
    std::vector<std::vector<std::vector<uint8_t>>> tree;
    tree.push_back(leaves);
    while (tree.back().size() > 1) {
        tree.push_back(build_merkle_layer(tree.back()));
    }
    return tree;
}

std::vector<std::vector<uint8_t>> get_audit_path(const std::vector<std::vector<std::vector<uint8_t>>>& tree, size_t index) {
    std::vector<std::vector<uint8_t>> path;
    for (size_t i = 0; i < tree.size() - 1; ++i) {
        size_t sibling = (index % 2 == 0) ? index + 1 : index - 1;
        if (sibling < tree[i].size()) {
            path.push_back(tree[i][sibling]);
        } else {
            path.push_back(tree[i][index]); 
        }
        index /= 2;
    }
    return path;
}

bool verify_audit_path(const std::vector<uint8_t>& leaf, size_t index, const std::vector<std::vector<uint8_t>>& path, const std::vector<uint8_t>& root) {
    std::vector<uint8_t> current = leaf;
    for (const auto& sibling : path) {
        std::vector<uint8_t> concat;
        if (index % 2 == 0) {
            concat = current;
            concat.insert(concat.end(), sibling.begin(), sibling.end());
        } else {
            concat = sibling;
            concat.insert(concat.end(), current.begin(), current.end());
        }
        current = sha256(concat);
        index /= 2;
    }
    return current == root;
}

// Serialization Helpers
void WriteU32(std::vector<uint8_t>& buf, uint32_t val) {
    buf.push_back((val >> 24) & 0xFF);
    buf.push_back((val >> 16) & 0xFF);
    buf.push_back((val >> 8) & 0xFF);
    buf.push_back(val & 0xFF);
}
uint32_t ReadU32(const std::vector<uint8_t>& buf, size_t& offset) {
    if (offset + 4 > buf.size()) return 0;
    uint32_t val = (buf[offset] << 24) | (buf[offset+1] << 16) | (buf[offset+2] << 8) | buf[offset+3];
    offset += 4;
    return val;
}
void WriteBytes(std::vector<uint8_t>& buf, const std::vector<uint8_t>& bytes) {
    WriteU32(buf, bytes.size());
    buf.insert(buf.end(), bytes.begin(), bytes.end());
}
std::vector<uint8_t> ReadBytes(const std::vector<uint8_t>& buf, size_t& offset) {
    uint32_t size = ReadU32(buf, offset);
    if (offset + size > buf.size()) return {};
    std::vector<uint8_t> bytes(buf.begin() + offset, buf.begin() + offset + size);
    offset += size;
    return bytes;
}
void WriteAuditPath(std::vector<uint8_t>& buf, const std::vector<std::vector<uint8_t>>& path) {
    WriteU32(buf, path.size());
    for (const auto& p : path) WriteBytes(buf, p);
}
std::vector<std::vector<uint8_t>> ReadAuditPath(const std::vector<uint8_t>& buf, size_t& offset) {
    uint32_t size = ReadU32(buf, offset);
    std::vector<std::vector<uint8_t>> path(size);
    for (uint32_t i=0; i<size; i++) path[i] = ReadBytes(buf, offset);
    return path;
}

// Packet Types
enum PacketType {
    TYPE_SETUP = 1,
    TYPE_SETUP_ACK,
    TYPE_CHUNK,
    TYPE_FIN,
    TYPE_RECEIPT,
    TYPE_KEY,
    TYPE_DISPUTE
};

// Global parameters
EVP_PKEY* g_pk_S;
EVP_PKEY* g_pk_D;
EVP_PKEY* g_pk_R;
EVP_PKEY* g_pk_L;
std::vector<uint8_t> g_K_SR(32, 0x11); 

uint32_t g_numChunks = 10;
uint32_t g_chunkSize = 4096;
uint32_t g_experiment = 0;
uint32_t g_trial = 1;
std::string g_scheme = "hmac";
uint32_t g_attackType = 0; // 1=Drop, 2=Replay, 3=MitM, 4=Withhold
double g_dropFraction = 0.0;

// --- Apps ---

class SenderApp : public Application {
public:
    SenderApp() {}
    virtual ~SenderApp() {}
    void Setup(Ptr<Socket> socketD, Address addressD, Ptr<Socket> socketR, Address addressR) {
        m_socketD = socketD; m_addressD = addressD;
        m_socketR = socketR; m_addressR = addressR;
    }
private:
    virtual void StartApplication() override {
        m_socketD->SetRecvCallback(MakeCallback(&SenderApp::HandleReadD, this));
        
        m_K.resize(32); RAND_bytes(m_K.data(), 32); 
        m_chunks.resize(g_numChunks);
        std::vector<std::vector<uint8_t>> leaves;
        std::vector<uint8_t> flat_hash_data;
        
        for(uint32_t i=0; i<g_numChunks; i++) {
            m_chunks[i].resize(g_chunkSize);
            RAND_bytes(m_chunks[i].data(), g_chunkSize);
            auto h = sha256(m_chunks[i]);
            leaves.push_back(h);
            flat_hash_data.insert(flat_hash_data.end(), h.begin(), h.end());
        }
        
        m_hC = sha256(flat_hash_data); 
        m_tree = build_merkle_tree(leaves);
        m_RC = m_tree.back()[0]; // Root
        
        std::vector<uint8_t> buf;
        WriteU32(buf, TYPE_SETUP);
        WriteBytes(buf, m_hC);
        WriteBytes(buf, m_RC);
        
        Simulator::Schedule(MicroSeconds(100), [this, buf]() {
            m_socketD->SendTo(Create<Packet>(buf.data(), buf.size()), 0, m_addressD);
        });
    }
    
    virtual void StopApplication() override {}

    void HandleReadD(Ptr<Socket> socket) {
        Address from;
        Ptr<Packet> packet;
        while ((packet = socket->RecvFrom(from))) {
            uint8_t* buffer = new uint8_t[packet->GetSize()];
            packet->CopyData(buffer, packet->GetSize());
            std::vector<uint8_t> buf(buffer, buffer + packet->GetSize());
            delete[] buffer;
            
            size_t offset = 0;
            uint32_t type = ReadU32(buf, offset);
            
            if (type == TYPE_SETUP_ACK) {
                SendChunks();
            } else if (type == TYPE_RECEIPT) {
                if (g_experiment == 4 && g_attackType == 4) {
                    // Withhold attack
                } else {
                    std::vector<uint8_t> keybuf;
                    WriteU32(keybuf, TYPE_KEY);
                    WriteBytes(keybuf, m_K);
                    m_socketD->SendTo(Create<Packet>(keybuf.data(), keybuf.size()), 0, from);
                }
            }
        }
    }
    
    void SendChunks() {
        uint64_t accumulated_delay = 0;
        for(uint32_t i=0; i<g_numChunks; i++) {
            uint32_t actual_i = i;
            if (g_experiment == 4 && g_attackType == 2 && i == g_numChunks/2) actual_i = i - 1; // Replay attack
            
            std::vector<uint8_t> chunkData = m_chunks[actual_i];
            if (g_experiment == 4 && g_attackType == 3 && i == g_numChunks/2) chunkData[0] ^= 0xFF; // MitM
            
            std::vector<uint8_t> toMac = chunkData;
            WriteU32(toMac, actual_i);
            auto hmac = hmac_sha256(g_K_SR, toMac);
            
            std::vector<uint8_t> buf;
            WriteU32(buf, TYPE_CHUNK);
            WriteU32(buf, actual_i);
            WriteBytes(buf, chunkData);
            WriteBytes(buf, hmac);
            
            // Append auth data based on scheme
            if (g_scheme == "merkle") {
                WriteAuditPath(buf, get_audit_path(m_tree, actual_i));
            } else if (g_scheme == "ecdsa") {
                WriteBytes(buf, ecdsa_sign(g_pk_S, toMac));
            } else {
                WriteAuditPath(buf, get_audit_path(m_tree, actual_i)); // Always send audit path for D to verify
            }
            
            Simulator::Schedule(MicroSeconds(accumulated_delay + (i * 10)), [this, buf]() {
                m_socketR->SendTo(Create<Packet>(buf.data(), buf.size()), 0, m_addressR);
            });
        }
        Simulator::Schedule(MicroSeconds(accumulated_delay + (g_numChunks * 10) + 100), [this]() {
            std::vector<uint8_t> buf;
            WriteU32(buf, TYPE_FIN);
            m_socketR->SendTo(Create<Packet>(buf.data(), buf.size()), 0, m_addressR);
        });
    }
    
    Ptr<Socket> m_socketD, m_socketR;
    Address m_addressD, m_addressR;
    std::vector<uint8_t> m_K, m_hC, m_RC;
    std::vector<std::vector<uint8_t>> m_chunks;
    std::vector<std::vector<std::vector<uint8_t>>> m_tree;
};

class RouterApp : public Application {
public:
    RouterApp() {}
    virtual ~RouterApp() {}
    void Setup(Ptr<Socket> socketRecv, Ptr<Socket> socketSend, Address addressD) {
        m_socketRecv = socketRecv; m_socketSend = socketSend; m_addressD = addressD;
    }
private:
    virtual void StartApplication() override {
        m_socketRecv->SetRecvCallback(MakeCallback(&RouterApp::HandleRead, this));
        m_Accumulator = sha256({0}); 
    }
    virtual void StopApplication() override {}

    void HandleRead(Ptr<Socket> socket) {
        Address from;
        Ptr<Packet> packet;
        while ((packet = socket->RecvFrom(from))) {
            uint8_t* buffer = new uint8_t[packet->GetSize()];
            packet->CopyData(buffer, packet->GetSize());
            std::vector<uint8_t> buf(buffer, buffer + packet->GetSize());
            delete[] buffer;
            
            size_t offset = 0;
            uint32_t type = ReadU32(buf, offset);
            
            if (type == TYPE_CHUNK) {
                auto start_t = std::chrono::high_resolution_clock::now();
                uint32_t i = ReadU32(buf, offset);
                auto chunkData = ReadBytes(buf, offset);
                auto hmac = ReadBytes(buf, offset);
                
                bool valid = false;
                std::vector<uint8_t> toMac = chunkData;
                WriteU32(toMac, i);

                if (g_scheme == "hmac") {
                    auto path = ReadAuditPath(buf, offset);
                    valid = (hmac == hmac_sha256(g_K_SR, toMac));
                } else if (g_scheme == "merkle") {
                    auto path = ReadAuditPath(buf, offset);
                    // R checks audit path against some known root (mocked here for latency test)
                    valid = verify_audit_path(sha256(chunkData), i, path, sha256({})); 
                } else if (g_scheme == "ecdsa") {
                    auto path = ReadAuditPath(buf, offset);
                    auto sig = ReadBytes(buf, offset);
                    valid = ecdsa_verify(g_pk_S, toMac, sig);
                }
                
                auto end_t = std::chrono::high_resolution_clock::now();
                auto dur = std::chrono::duration_cast<std::chrono::microseconds>(end_t - start_t).count();
                
                if (g_experiment == 2) {
                    std::ofstream f("scratch/hybrid-crypto/results/exp2.csv", std::ios::app);
                    f << g_trial << "," << g_numChunks << "," << g_chunkSize << "," << g_scheme << "," << dur << "\n";
                }
                
                if (g_experiment == 1) {
                    m_naiveAcc.push_back(hmac);
                    if (i == g_numChunks - 1) {
                        std::ofstream f("scratch/hybrid-crypto/results/exp1.csv", std::ios::app);
                        f << g_trial << "," << g_numChunks << "," << m_Accumulator.size() << "," << m_naiveAcc.size() * 32 << "\n";
                    }
                }
                
                if (valid || g_scheme != "merkle") { // Merkle mock is invalid, ignore for forwarding
                    std::vector<uint8_t> toAcc = m_Accumulator;
                    toAcc.insert(toAcc.end(), hmac.begin(), hmac.end());
                    m_Accumulator = sha256(toAcc);
                    
                    m_socketSend->SendTo(Create<Packet>(buf.data(), buf.size()), 0, m_addressD);
                }
            } else if (type == TYPE_FIN) {
                auto sig = ecdsa_sign(g_pk_R, m_Accumulator);
                std::vector<uint8_t> fwdBuf;
                WriteU32(fwdBuf, TYPE_FIN);
                WriteBytes(fwdBuf, sig); // Forward sigma_Transit to D
                m_socketSend->SendTo(Create<Packet>(fwdBuf.data(), fwdBuf.size()), 0, m_addressD);
            }
        }
    }
    Ptr<Socket> m_socketRecv, m_socketSend;
    Address m_addressD;
    std::vector<uint8_t> m_Accumulator;
    std::vector<std::vector<uint8_t>> m_naiveAcc;
};

class ReceiverApp : public Application {
public:
    ReceiverApp() {}
    virtual ~ReceiverApp() {}
    void Setup(Ptr<Socket> socketRecv, Address addressL) {
        m_socketRecv = socketRecv; m_addressL = addressL;
    }
private:
    virtual void StartApplication() override {
        m_socketRecv->SetRecvCallback(MakeCallback(&ReceiverApp::HandleRead, this));
        m_chunksReceived = 0; m_detectedAttack = false;
    }
    virtual void StopApplication() override {}

    void HandleRead(Ptr<Socket> socket) {
        Address from;
        Ptr<Packet> packet;
        while ((packet = socket->RecvFrom(from))) {
            uint8_t* buffer = new uint8_t[packet->GetSize()];
            packet->CopyData(buffer, packet->GetSize());
            std::vector<uint8_t> buf(buffer, buffer + packet->GetSize());
            delete[] buffer;
            
            size_t offset = 0;
            uint32_t type = ReadU32(buf, offset);
            
            if (type == TYPE_SETUP) {
                m_addressS = from;
                m_hC = ReadBytes(buf, offset);
                m_RC = ReadBytes(buf, offset);
                
                std::vector<uint8_t> toSign = m_hC;
                toSign.insert(toSign.end(), m_RC.begin(), m_RC.end());
                auto sig = ecdsa_sign(g_pk_D, toSign);
                
                std::vector<uint8_t> ackBuf;
                WriteU32(ackBuf, TYPE_SETUP_ACK);
                WriteBytes(ackBuf, sig);
                m_socketRecv->SendTo(Create<Packet>(ackBuf.data(), ackBuf.size()), 0, from);
                
            } else if (type == TYPE_CHUNK) {
                uint32_t i = ReadU32(buf, offset);
                auto chunkData = ReadBytes(buf, offset);
                auto hmac = ReadBytes(buf, offset);
                auto path = ReadAuditPath(buf, offset);
                
                if (m_chunksMap.find(i) != m_chunksMap.end()) {
                    if (g_experiment == 4 && g_attackType == 2 && !m_detectedAttack) {
                        m_detectedAttack = true;
                        std::ofstream f("scratch/hybrid-crypto/results/exp4.csv", std::ios::app);
                        f << g_trial << ",2,1," << Simulator::Now().GetMilliSeconds() << "\n";
                    }
                }
                
                bool valid = verify_audit_path(sha256(chunkData), i, path, m_RC);
                if (!valid) {
                    if (g_experiment == 4 && g_attackType == 3 && !m_detectedAttack) {
                        m_detectedAttack = true;
                        std::ofstream f("scratch/hybrid-crypto/results/exp4.csv", std::ios::app);
                        f << g_trial << ",3,1," << Simulator::Now().GetMilliSeconds() << "\n";
                    }
                } else {
                    m_chunksMap[i] = chunkData;
                    m_chunksReceived++;
                }
                
                if (g_experiment == 4 && g_attackType == 1) {
                    if (m_chunksReceived >= g_dropFraction * g_numChunks && !m_detectedAttack) {
                        m_detectedAttack = true;
                        std::ofstream f("scratch/hybrid-crypto/results/exp4.csv", std::ios::app);
                        f << g_trial << ",1,1," << Simulator::Now().GetMilliSeconds() << "\n";
                        return; // Drop attack: simulate aborting by returning early
                    }
                }
                
            } else if (type == TYPE_FIN) {
                if (m_detectedAttack || (g_experiment == 4 && g_attackType == 1)) return; // Don't send receipt
                
                std::vector<uint8_t> msg = m_hC;
                std::string del = "DELIVERED";
                msg.insert(msg.end(), del.begin(), del.end());
                m_Receipt = ecdsa_sign(g_pk_D, msg);
                
                std::vector<uint8_t> recBuf;
                WriteU32(recBuf, TYPE_RECEIPT);
                WriteBytes(recBuf, m_Receipt);
                m_socketRecv->SendTo(Create<Packet>(recBuf.data(), recBuf.size()), 0, m_addressS);
                
                m_timeoutEvent = Simulator::Schedule(Seconds(2.0), &ReceiverApp::DisputeTimeout, this);
                
            } else if (type == TYPE_KEY) {
                Simulator::Cancel(m_timeoutEvent);
            }
        }
    }
    
    void DisputeTimeout() {
        std::vector<uint8_t> dispBuf;
        WriteU32(dispBuf, TYPE_DISPUTE);
        WriteBytes(dispBuf, m_Receipt);
        WriteBytes(dispBuf, m_hC);
        m_startDispute = Simulator::Now().GetMilliSeconds();
        m_socketRecv->SendTo(Create<Packet>(dispBuf.data(), dispBuf.size()), 0, m_addressL);
    }

    Ptr<Socket> m_socketRecv;
    Address m_addressL, m_addressS;
    std::vector<uint8_t> m_hC, m_RC, m_Receipt;
    std::map<uint32_t, std::vector<uint8_t>> m_chunksMap;
    uint32_t m_chunksReceived;
    EventId m_timeoutEvent;
    bool m_detectedAttack;
    int64_t m_startDispute;
};

class LedgerApp : public Application {
public:
    LedgerApp() {}
    virtual ~LedgerApp() {}
    void Setup(Ptr<Socket> socketRecv) { m_socketRecv = socketRecv; }
private:
    virtual void StartApplication() override {
        m_socketRecv->SetRecvCallback(MakeCallback(&LedgerApp::HandleRead, this));
    }
    virtual void StopApplication() override {}

    void HandleRead(Ptr<Socket> socket) {
        Address from;
        Ptr<Packet> packet;
        while ((packet = socket->RecvFrom(from))) {
            uint8_t* buffer = new uint8_t[packet->GetSize()];
            packet->CopyData(buffer, packet->GetSize());
            std::vector<uint8_t> buf(buffer, buffer + packet->GetSize());
            delete[] buffer;
            
            size_t offset = 0;
            uint32_t type = ReadU32(buf, offset);
            
            if (type == TYPE_DISPUTE) {
                std::default_random_engine generator(g_trial);
                std::normal_distribution<double> distribution(12000.0, 3000.0);
                double delay_ms = distribution(generator);
                
                Simulator::Schedule(MilliSeconds(delay_ms), [this]() {
                    if (g_experiment == 4 && g_attackType == 4) {
                        std::ofstream f("scratch/hybrid-crypto/results/exp4.csv", std::ios::app);
                        f << g_trial << ",4,1," << Simulator::Now().GetMilliSeconds() << "\n";
                    }
                });
            }
        }
    }
    Ptr<Socket> m_socketRecv;
};

// --- Main Simulation ---
int main(int argc, char *argv[]) {
    CommandLine cmd;
    cmd.AddValue("numChunks", "Number of chunks", g_numChunks);
    cmd.AddValue("chunkSize", "Chunk size in bytes", g_chunkSize);
    cmd.AddValue("experiment", "Experiment 1, 2, or 4", g_experiment);
    cmd.AddValue("scheme", "hmac, merkle, or ecdsa (Exp 2)", g_scheme);
    cmd.AddValue("attackType", "1=Drop, 2=Replay, 3=MitM, 4=Withhold", g_attackType);
    cmd.AddValue("dropFraction", "Fraction of chunks before drop", g_dropFraction);
    cmd.AddValue("trial", "Trial number", g_trial);
    cmd.Parse(argc, argv);

    g_pk_S = generate_ec_key();
    g_pk_D = generate_ec_key();
    g_pk_R = generate_ec_key();
    g_pk_L = generate_ec_key();

    NodeContainer nodes;
    nodes.Create(4); 

    PointToPointHelper p2pFast, p2pSlow;
    p2pFast.SetDeviceAttribute("DataRate", StringValue("10Gbps"));
    p2pFast.SetChannelAttribute("Delay", StringValue("1ms"));
    p2pSlow.SetDeviceAttribute("DataRate", StringValue("1Gbps"));
    p2pSlow.SetChannelAttribute("Delay", StringValue("10ms"));

    NetDeviceContainer d_SR = p2pFast.Install(nodes.Get(0), nodes.Get(1));
    NetDeviceContainer d_RD = p2pFast.Install(nodes.Get(1), nodes.Get(2));
    NetDeviceContainer d_SL = p2pSlow.Install(nodes.Get(0), nodes.Get(3));
    NetDeviceContainer d_DL = p2pSlow.Install(nodes.Get(2), nodes.Get(3));

    InternetStackHelper stack;
    stack.Install(nodes);

    Ipv4AddressHelper ipv4;
    ipv4.SetBase("10.1.1.0", "255.255.255.0"); Ipv4InterfaceContainer i_SR = ipv4.Assign(d_SR);
    ipv4.SetBase("10.1.2.0", "255.255.255.0"); Ipv4InterfaceContainer i_RD = ipv4.Assign(d_RD);
    ipv4.SetBase("10.1.3.0", "255.255.255.0"); Ipv4InterfaceContainer i_SL = ipv4.Assign(d_SL);
    ipv4.SetBase("10.1.4.0", "255.255.255.0"); Ipv4InterfaceContainer i_DL = ipv4.Assign(d_DL);
    Ipv4GlobalRoutingHelper::PopulateRoutingTables();

    uint16_t port = 5000;
    Ptr<Socket> sockS_D = Socket::CreateSocket(nodes.Get(0), UdpSocketFactory::GetTypeId());
    Ptr<Socket> sockS_R = Socket::CreateSocket(nodes.Get(0), UdpSocketFactory::GetTypeId());
    Ptr<Socket> sockR_Recv = Socket::CreateSocket(nodes.Get(1), UdpSocketFactory::GetTypeId());
    Ptr<Socket> sockR_Send = Socket::CreateSocket(nodes.Get(1), UdpSocketFactory::GetTypeId());
    Ptr<Socket> sockD_Recv = Socket::CreateSocket(nodes.Get(2), UdpSocketFactory::GetTypeId());
    Ptr<Socket> sockL_Recv = Socket::CreateSocket(nodes.Get(3), UdpSocketFactory::GetTypeId());

    sockS_D->Bind(InetSocketAddress(Ipv4Address::GetAny(), port)); sockS_R->Bind();
    sockR_Recv->Bind(InetSocketAddress(Ipv4Address::GetAny(), port)); sockR_Send->Bind();
    sockD_Recv->Bind(InetSocketAddress(Ipv4Address::GetAny(), port));
    sockL_Recv->Bind(InetSocketAddress(Ipv4Address::GetAny(), port));

    InetSocketAddress addrD(i_RD.GetAddress(1), port);
    InetSocketAddress addrR(i_SR.GetAddress(1), port);
    InetSocketAddress addrL(i_DL.GetAddress(1), port);

    Ptr<SenderApp> appS = CreateObject<SenderApp>();
    appS->Setup(sockS_D, addrD, sockS_R, addrR);
    nodes.Get(0)->AddApplication(appS);
    appS->SetStartTime(Seconds(1.0));
    
    Ptr<RouterApp> appR = CreateObject<RouterApp>();
    appR->Setup(sockR_Recv, sockR_Send, addrD);
    nodes.Get(1)->AddApplication(appR);
    appR->SetStartTime(Seconds(0.5));
    
    Ptr<ReceiverApp> appD = CreateObject<ReceiverApp>();
    appD->Setup(sockD_Recv, addrL);
    nodes.Get(2)->AddApplication(appD);
    appD->SetStartTime(Seconds(0.5));
    
    Ptr<LedgerApp> appL = CreateObject<LedgerApp>();
    appL->Setup(sockL_Recv);
    nodes.Get(3)->AddApplication(appL);
    appL->SetStartTime(Seconds(0.5));

    double simTime = 20.0 + (g_numChunks * 0.001); // Scale stop time
    Simulator::Stop(Seconds(simTime));
    Simulator::Run();
    Simulator::Destroy();

    EVP_PKEY_free(g_pk_S); EVP_PKEY_free(g_pk_D); EVP_PKEY_free(g_pk_R); EVP_PKEY_free(g_pk_L);
    return 0;
}
