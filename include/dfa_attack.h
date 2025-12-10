#ifndef DFA_ATTACK_H
#define DFA_ATTACK_H

#include <cstdint>
#include <array>
#include <vector>
#include <set>

// Differential Fault Analysis attack on AES-128
// Based on Piret & Quisquater attack (fault between rounds 8 and 9 MixColumns)
class DFAAttack {
public:
    using Block = std::array<uint8_t, 16>;
    
    // Inverse S-box for DFA calculations
    static const uint8_t inv_sbox[256];
    static const uint8_t sbox[256];
    
    struct FaultPair {
        Block correct;
        Block faulty;
        int fault_column;  // Which column was faulted (0-3)
    };
    
    DFAAttack();
    
    // Add a correct/faulty ciphertext pair
    void addPair(const Block& correct, const Block& faulty, int fault_col);
    
    // Attempt key recovery - returns true if successful
    bool recoverKey(Block& recovered_key);
    
    // Get key candidates for a specific column
    std::vector<std::array<uint8_t, 4>> getColumnKeyCandidates(int col);
    
    // Verify recovered key with known plaintext/ciphertext
    bool verifyKey(const Block& key, const Block& plaintext, const Block& ciphertext);

private:
    std::vector<FaultPair> pairs;
    
    // Key candidates for each column of round 10 key
    std::array<std::set<uint32_t>, 4> columnCandidates;
    
    // Galois field operations
    static uint8_t gmul(uint8_t a, uint8_t b);
    static uint8_t gmul2(uint8_t a);
    static uint8_t gmul3(uint8_t a);
    
    // Analyze a single fault pair to find key candidates
    void analyzePair(const FaultPair& pair);
    
    // Check if a fault difference is consistent with single-byte fault
    bool checkFaultEquation(uint8_t d0, uint8_t d1, uint8_t d2, uint8_t d3,
                           uint8_t k0, uint8_t k1, uint8_t k2, uint8_t k3,
                           uint8_t c0, uint8_t c1, uint8_t c2, uint8_t c3,
                           uint8_t cf0, uint8_t cf1, uint8_t cf2, uint8_t cf3);
    
    // Reverse key schedule to get original key from round 10 key
    Block reverseKeySchedule(const Block& round10Key);
};

#endif // DFA_ATTACK_H
