#ifndef AES_H
#define AES_H

#include <cstdint>
#include <array>

// AES-128 implementation
class AES {
public:
    static constexpr int BLOCK_SIZE = 16;  // 128 bits
    static constexpr int KEY_SIZE = 16;    // 128 bits
    static constexpr int NUM_ROUNDS = 10;

    using Block = std::array<uint8_t, BLOCK_SIZE>;
    using Key = std::array<uint8_t, KEY_SIZE>;
    using State = std::array<std::array<uint8_t, 4>, 4>;

    AES();
    
    void setKey(const Key& key);
    Block encrypt(const Block& plaintext);
    
    // Expose internal state for fault injection
    State& getState() { return state; }
    const State& getState() const { return state; }
    
    // Individual round functions (exposed for fault injection)
    void subBytes();
    void shiftRows();
    void mixColumns();
    void addRoundKey(int round);
    
    // Get current round for fault injection targeting
    int getCurrentRound() const { return currentRound; }

private:
    State state;
    std::array<std::array<uint8_t, 4>, 44> roundKeys;  // Expanded key schedule
    int currentRound;
    
    void keyExpansion(const Key& key);
    void blockToState(const Block& block);
    Block stateToBlock();
    
    // S-box lookup
    static const uint8_t sbox[256];
    static const uint8_t rcon[11];
};

#endif // AES_H
