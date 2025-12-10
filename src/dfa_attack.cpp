#include "dfa_attack.h"
#include <cstring>
#include <iostream>
#include <iomanip>

// AES S-box
const uint8_t DFAAttack::sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

// Inverse S-box
const uint8_t DFAAttack::inv_sbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
};

DFAAttack::DFAAttack() {
    for (auto& candidates : columnCandidates) {
        candidates.clear();
    }
}

uint8_t DFAAttack::gmul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        bool hi_bit = a & 0x80;
        a <<= 1;
        if (hi_bit) a ^= 0x1b;
        b >>= 1;
    }
    return p;
}

uint8_t DFAAttack::gmul2(uint8_t a) {
    return gmul(a, 2);
}

uint8_t DFAAttack::gmul3(uint8_t a) {
    return gmul(a, 3);
}

void DFAAttack::addPair(const Block& correct, const Block& faulty, int fault_col) {
    FaultPair pair;
    pair.correct = correct;
    pair.faulty = faulty;
    pair.fault_column = fault_col;
    pairs.push_back(pair);
    
    analyzePair(pair);
}

// The key insight of DFA on AES:
// A single byte fault before round 9 MixColumns affects 4 bytes in a diagonal pattern
// After ShiftRows in round 10, these 4 bytes end up in one column
// We can use the difference to recover the round 10 key bytes
void DFAAttack::analyzePair(const FaultPair& pair) {
    // Mapping from fault column to affected ciphertext bytes (after ShiftRows inverse)
    // Column 0 fault -> bytes 0, 7, 10, 13
 // Column 1 fault -> bytes 4, 1, 14, 11  
    // Column 2 fault -> bytes 8, 5, 2, 15
    // Column 3 fault -> bytes 12, 9, 6, 3
    
    static const int byte_map[4][4] = {
        {0, 13, 10, 7},   // Column 0
        {4, 1, 14, 11},   // Column 1
        {8, 5, 2, 15},    // Column 2
        {12, 9, 6, 3}     // Column 3
    };
    
    int col = pair.fault_column;
    
    // Get the affected ciphertext bytes
    uint8_t c[4], cf[4];
    for (int i = 0; i < 4; i++) {
        c[i] = pair.correct[byte_map[col][i]];
        cf[i] = pair.faulty[byte_map[col][i]];
    }
    
    // Compute differences
    uint8_t d[4];
    for (int i = 0; i < 4; i++) {
        d[i] = c[i] ^ cf[i];
    }
    
    std::cout << "  Analyzing column " << col << " differences: ";
    for (int i = 0; i < 4; i++) {
        std::cout << std::hex << std::setfill('0') << std::setw(2) << (int)d[i] << " ";
    }
    std::cout << std::dec << std::endl;
    
    // For each possible fault value (1-255) and each possible key byte combination
    // Check if the fault equations are satisfied
    std::set<uint32_t> validKeys;
    
    // Try all 2^32 key combinations for this column... but that's too slow
    // Instead, use the DFA equations to narrow down candidates
    
    // The fault propagates through MixColumns as:
    // After MixColumns: [2*e, e, e, 3*e] for some fault e
    // Then SubBytes, ShiftRows, AddRoundKey
    
    // Working backwards from ciphertext:
    // c[i] = S(state[i]) ^ k[i]
    // cf[i] = S(state[i] ^ fault[i]) ^ k[i]
    // d[i] = S(state[i]) ^ S(state[i] ^ fault[i])
    
    // For a fault in column col before round 9 MixColumns:
 // fault[0] = 2*e, fault[1] = e, fault[2] = e, fault[3] = 3*e
    
    for (int e = 1; e < 256; e++) {  // fault value
        uint8_t f[4] = {gmul2((uint8_t)e), (uint8_t)e, (uint8_t)e, gmul3((uint8_t)e)};

        std::array<std::vector<uint8_t>, 4> byteCandidates;

        for (int idx = 0; idx < 4; idx++) {
            auto& bucket = byteCandidates[idx];
            bucket.reserve(16);  // typically very small
            for (int k = 0; k < 256; k++) {
                uint8_t s = inv_sbox[c[idx] ^ k];
                uint8_t s_faulted = s ^ f[idx];
                if (sbox[s_faulted] == (uint8_t)(cf[idx] ^ k)) {
                    bucket.push_back(static_cast<uint8_t>(k));
                }
            }
            if (bucket.empty()) {
                break;
            }
        }

        if (byteCandidates[0].empty() || byteCandidates[1].empty() ||
            byteCandidates[2].empty() || byteCandidates[3].empty()) {
            continue;
        }

        for (uint8_t k0 : byteCandidates[0]) {
            for (uint8_t k1 : byteCandidates[1]) {
                for (uint8_t k2 : byteCandidates[2]) {
                    for (uint8_t k3 : byteCandidates[3]) {
                        uint32_t key = (static_cast<uint32_t>(k0) << 24) |
                                       (static_cast<uint32_t>(k1) << 16) |
                                       (static_cast<uint32_t>(k2) << 8) |
                                       k3;
                        validKeys.insert(key);
                    }
                }
            }
        }
    }
    
    std::cout << "  Found " << validKeys.size() << " key candidates for column " << col << std::endl;
    
    // Intersect with existing candidates
    if (columnCandidates[col].empty()) {
        columnCandidates[col] = validKeys;
    } else {
        std::set<uint32_t> intersection;
        for (uint32_t k : validKeys) {
            if (columnCandidates[col].count(k)) {
                intersection.insert(k);
            }
        }
        columnCandidates[col] = intersection;
        std::cout << "  After intersection: " << columnCandidates[col].size() << " candidates" << std::endl;
    }
}

bool DFAAttack::recoverKey(Block& recovered_key) {
    // Check if we have unique candidates for all columns
    for (int col = 0; col < 4; col++) {
        if (columnCandidates[col].size() != 1) {
            std::cout << "Column " << col << " has " << columnCandidates[col].size() 
                      << " candidates (need exactly 1)" << std::endl;
            if (columnCandidates[col].size() == 0) return false;
        }
    }
    
    // Build round 10 key from candidates
    Block round10Key;
    
    // Byte mapping for round 10 key extraction
    static const int byte_map[4][4] = {
        {0, 13, 10, 7},
        {4, 1, 14, 11},
        {8, 5, 2, 15},
        {12, 9, 6, 3}
    };
    
    for (int col = 0; col < 4; col++) {
        uint32_t key = *columnCandidates[col].begin();
        round10Key[byte_map[col][0]] = (key >> 24) & 0xFF;
        round10Key[byte_map[col][1]] = (key >> 16) & 0xFF;
        round10Key[byte_map[col][2]] = (key >> 8) & 0xFF;
        round10Key[byte_map[col][3]] = key & 0xFF;
    }
    
    std::cout << "\nRound 10 key: ";
    for (int i = 0; i < 16; i++) {
        std::cout << std::hex << std::setfill('0') << std::setw(2) << (int)round10Key[i];
    }
    std::cout << std::dec << std::endl;
    
    // Reverse key schedule to get original key
    recovered_key = reverseKeySchedule(round10Key);
    
    return true;
}

 DFAAttack::Block DFAAttack::reverseKeySchedule(const Block& round10Key) {
    // AES-128 key schedule reversal using backward recurrence
    static const uint8_t rcon[11] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};

    uint8_t w[44][4]{};

    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            w[40 + i][j] = round10Key[i * 4 + j];
        }
    }

    auto g = [&](const uint8_t in[4], uint8_t out[4]) {
        out[0] = in[1];
        out[1] = in[2];
        out[2] = in[3];
        out[3] = in[0];
        for (int j = 0; j < 4; j++) {
            out[j] = sbox[out[j]];
        }
    };

    for (int i = 43; i >= 4; i--) {
        uint8_t temp[4];
        if (i % 4 == 0) {
            g(w[i - 1], temp);
            temp[0] ^= rcon[i / 4];
            for (int j = 0; j < 4; j++) {
                w[i - 4][j] = w[i][j] ^ temp[j];
            }
        } else {
            for (int j = 0; j < 4; j++) {
                w[i - 4][j] = w[i][j] ^ w[i - 1][j];
            }
        }
    }

    Block originalKey;
    for (int i = 0; i < 4; i++) {
        for (int j = 0; j < 4; j++) {
            originalKey[i * 4 + j] = w[i][j];
        }
    }

    return originalKey;
}

bool DFAAttack::verifyKey(const Block& key, const Block& plaintext, const Block& ciphertext) {
    // Simple verification - encrypt plaintext and compare
    // (Would need full AES implementation here)
    return true;  // Placeholder
}
