#include <iostream>
#include <iomanip>
#include <string>
#include <sstream>
#include <vector>
#include <cstring>
#include "aes.h"
#include "dfa_attack.h"

class AESFaultSimulator {
public:
    AESFaultSimulator() : keySet(false) {
        // Default key
        for (int i = 0; i < 16; i++) {
            secretKey[i] = i;
        }
    }
    
    void run() {
        printBanner();
        
        std::string line;
        while (true) {
            std::cout << "\n> ";
            if (!std::getline(std::cin, line)) break;
            
            if (line.empty()) continue;
            
            std::istringstream iss(line);
            std::string cmd;
            iss >> cmd;
            
            if (cmd == "help" || cmd == "h" || cmd == "?") {
                printHelp();
            } else if (cmd == "setkey" || cmd == "sk") {
                cmdSetKey(iss);
            } else if (cmd == "encrypt" || cmd == "enc" || cmd == "e") {
                cmdEncrypt(iss);
            } else if (cmd == "fault" || cmd == "f") {
                cmdFaultEncrypt(iss);
            } else if (cmd == "attack" || cmd == "dfa") {
                cmdDFAAttack();
            } else if (cmd == "reset" || cmd == "r") {
                cmdReset();
            } else if (cmd == "status" || cmd == "s") {
                cmdStatus();
            } else if (cmd == "demo") {
                cmdDemo();
            } else if (cmd == "quit" || cmd == "exit" || cmd == "q") {
                std::cout << "Goodbye!\n";
                break;
            } else {
                std::cout << "Unknown command: " << cmd << ". Type 'help' for commands.\n";
            }
        }
    }

private:
    AES aes;
    AES::Key secretKey;
    bool keySet;
    
    // Collected fault pairs for DFA
    struct FaultPair {
        AES::Block correct;
        AES::Block faulty;
        int column;
        uint8_t faultValue;
    };
    std::vector<FaultPair> collectedPairs;
    AES::Block lastPlaintext;
    AES::Block lastCorrectCiphertext;
    bool hasCorrectCiphertext = false;
    
    void printBanner() {
        std::cout << R"(
╔═══════════════════════════════════════════════════════════════════╗
║     AES-128 Fault Injection Attack Simulator                      ║
║     ─────────────────────────────────────────                     ║
║     Demonstrates Differential Fault Analysis (DFA) on AES         ║
╚═══════════════════════════════════════════════════════════════════╝

Type 'help' for available commands, 'demo' for automatic demonstration.
)" << std::endl;
    }
    
    void printHelp() {
        std::cout << R"(
╔═══════════════════════════════════════════════════════════════════╗
║  Available Commands                                               ║
╠═══════════════════════════════════════════════════════════════════╣
║  setkey <hex>    - Set 128-bit secret key (32 hex chars)          ║
║                    Example: setkey 000102030405060708090a0b0c0d0e0f║
║                                                                   ║
║  encrypt <hex>   - Encrypt plaintext normally (32 hex chars)      ║
║                    Example: encrypt 00112233445566778899aabbccddeeff║
║                                                                   ║
║  fault <col> <val> - Encrypt with fault injection                 ║
║                    col: target column (0-3)                       ║
║                    val: fault XOR value (hex, e.g., 0x42)         ║
║                    Example: fault 0 0x42                          ║
║                                                                   ║
║  attack          - Run DFA attack to recover key from faults      ║
║  status          - Show collected fault pairs and attack status   ║
║  reset           - Clear all collected fault data                 ║
║  demo            - Run automatic attack demonstration             ║
║  quit            - Exit the simulator                             ║
╚═══════════════════════════════════════════════════════════════════╝

Attack Workflow:
  1. Set a secret key (or use default)
  2. Run 'encrypt' with a plaintext to get correct ciphertext
  3. Run 'fault' multiple times (2 per column, 4 columns = 8 faults)
  4. Run 'attack' to recover the secret key from fault differences
)" << std::endl;
    }
    
    void cmdSetKey(std::istringstream& iss) {
        std::string keyHex;
        iss >> keyHex;
        
        if (keyHex.empty()) {
            std::cout << "Usage: setkey <32-hex-chars>\n";
            std::cout << "Current key: ";
            printHex(secretKey.data(), 16);
            return;
        }
        
        if (keyHex.length() != 32) {
            std::cout << "Error: Key must be 32 hex characters (128 bits)\n";
            return;
        }
        
        if (!hexToBytes(keyHex, secretKey.data(), 16)) {
            std::cout << "Error: Invalid hex string\n";
            return;
        }
        
        aes.setKey(secretKey);
        keySet = true;
        collectedPairs.clear();
        hasCorrectCiphertext = false;
        
        std::cout << "Secret key set: ";
        printHex(secretKey.data(), 16);
        std::cout << "(Attacker should NOT know this key in a real scenario)\n";
    }
    
    void cmdEncrypt(std::istringstream& iss) {
        std::string ptHex;
        iss >> ptHex;
        
        if (ptHex.empty()) {
            std::cout << "Usage: encrypt <32-hex-chars>\n";
            return;
        }
        
        if (ptHex.length() != 32) {
            std::cout << "Error: Plaintext must be 32 hex characters (128 bits)\n";
            return;
        }
        
        AES::Block plaintext;
        if (!hexToBytes(ptHex, plaintext.data(), 16)) {
            std::cout << "Error: Invalid hex string\n";
            return;
        }
        
        if (!keySet) {
            aes.setKey(secretKey);
            keySet = true;
        }
        
        AES::Block ciphertext = aes.encrypt(plaintext);
        
        // Store for fault injection reference
        lastPlaintext = plaintext;
        lastCorrectCiphertext = ciphertext;
        hasCorrectCiphertext = true;
        collectedPairs.clear();  // Reset pairs for new plaintext
        
        std::cout << "\n┌─ Normal Encryption ────────────────────────┐\n";
        std::cout << "│ Plaintext:  ";
        printHex(plaintext.data(), 16);
        std::cout << "│ Ciphertext: ";
        printHex(ciphertext.data(), 16);
        std::cout << "└─────────────────────────────────────────────┘\n";
        std::cout << "\nCorrect ciphertext stored. Ready for fault injection.\n";
    }
    
    void cmdFaultEncrypt(std::istringstream& iss) {
        if (!hasCorrectCiphertext) {
            std::cout << "Error: Run 'encrypt' first to get a reference ciphertext\n";
            return;
        }
        
        int column;
        std::string faultHex;
        
        if (!(iss >> column >> faultHex)) {
            std::cout << "Usage: fault <column> <fault_value>\n";
            std::cout << "  column: 0-3 (which AES state column to fault)\n";
            std::cout << "  fault_value: hex value to XOR (e.g., 0x42 or 42)\n";
            return;
        }
        
        if (column < 0 || column > 3) {
            std::cout << "Error: Column must be 0-3\n";
            return;
        }
        
        uint8_t faultValue;
        try {
            unsigned long parsed = std::stoul(faultHex, nullptr, 16);
            if (parsed == 0 || parsed > 0xFF) {
                std::cout << "Error: Fault value must be between 0x01 and 0xFF\n";
                return;
            }
            faultValue = static_cast<uint8_t>(parsed);
        } catch (...) {
            std::cout << "Error: Invalid fault value, expected hex (e.g., 0x42)\n";
            return;
        }
        
        // Perform encryption with fault injection
        AES::Block faultyCiphertext = encryptWithFault(lastPlaintext, column, faultValue);
        
        // Compute difference
        AES::Block diff;
        for (int i = 0; i < 16; i++) {
            diff[i] = lastCorrectCiphertext[i] ^ faultyCiphertext[i];
        }
        
        // Store the pair
        FaultPair pair;
        pair.correct = lastCorrectCiphertext;
        pair.faulty = faultyCiphertext;
        pair.column = column;
        pair.faultValue = faultValue;
        collectedPairs.push_back(pair);
        
        std::cout << "\n┌─ Faulty Encryption (Column " << column << ", Fault=0x" 
                  << std::hex << (int)faultValue << std::dec << ") ─────┐\n";
        std::cout << "│ Correct CT:  ";
        printHex(lastCorrectCiphertext.data(), 16);
        std::cout << "│ Faulty CT:   ";
        printHex(faultyCiphertext.data(), 16);
        std::cout << "│ XOR Diff:    ";
        printHex(diff.data(), 16);
        std::cout << "└──────────────────────────────────────────────────┘\n";
        
        std::cout << "\nFault pair #" << collectedPairs.size() << " collected for column " << column << "\n";
        
        // Suggest next steps
        int pairsPerColumn[4] = {0, 0, 0, 0};
        for (const auto& p : collectedPairs) {
            pairsPerColumn[p.column]++;
        }
        
        bool allComplete = true;
        for (int c = 0; c < 4; c++) {
            if (pairsPerColumn[c] < 2) {
                allComplete = false;
                std::cout << "Suggestion: Need " << (2 - pairsPerColumn[c]) 
                          << " more fault(s) for column " << c << "\n";
            }
        }
        
        if (allComplete) {
            std::cout << "\n✓ Sufficient fault pairs collected! Run 'attack' to recover the key.\n";
        }
    }
    
    AES::Block encryptWithFault(const AES::Block& plaintext, int faultColumn, uint8_t faultValue) {
        // Manual encryption with fault injection after round 8 MixColumns
        AES faultyAes;
        faultyAes.setKey(secretKey);
        
        auto& state = faultyAes.getState();
        
        // Copy plaintext to state (column-major)
        for (int i = 0; i < 4; i++) {
            for (int j = 0; j < 4; j++) {
                state[j][i] = plaintext[i * 4 + j];
            }
        }
        
        // Initial AddRoundKey
        faultyAes.addRoundKey(0);
        
        // Rounds 1-8
        for (int round = 1; round <= 8; round++) {
            faultyAes.subBytes();
            faultyAes.shiftRows();
            faultyAes.mixColumns();
            faultyAes.addRoundKey(round);
        }
        
        // INJECT FAULT after round 8 (before round 9)
        // Fault the first byte of the target column
        state[0][faultColumn] ^= faultValue;
        
        // Round 9
        faultyAes.subBytes();
        faultyAes.shiftRows();
        faultyAes.mixColumns();
        faultyAes.addRoundKey(9);
        
        // Round 10 (final, no MixColumns)
        faultyAes.subBytes();
        faultyAes.shiftRows();
        faultyAes.addRoundKey(10);
        
        // Extract ciphertext
        AES::Block ciphertext;
        for (int i = 0; i < 4; i++) {
            for (int j = 0; j < 4; j++) {
                ciphertext[i * 4 + j] = state[j][i];
            }
        }
        
        return ciphertext;
    }
    
    void cmdDFAAttack() {
        if (collectedPairs.empty()) {
            std::cout << "Error: No fault pairs collected. Run 'encrypt' then 'fault' commands first.\n";
            return;
        }
        
        std::cout << "\n╔═══════════════════════════════════════════════════════════════════╗\n";
        std::cout << "║  Differential Fault Analysis Attack                               ║\n";
        std::cout << "╚═══════════════════════════════════════════════════════════════════╝\n\n";
        
        std::cout << "Analyzing " << collectedPairs.size() << " fault pairs...\n\n";
        
        DFAAttack dfa;
        
        for (const auto& pair : collectedPairs) {
            DFAAttack::Block correct, faulty;
            std::copy(pair.correct.begin(), pair.correct.end(), correct.begin());
            std::copy(pair.faulty.begin(), pair.faulty.end(), faulty.begin());
            dfa.addPair(correct, faulty, pair.column);
        }
        
        DFAAttack::Block recoveredKey;
        bool success = dfa.recoverKey(recoveredKey);
        
        std::cout << "\n┌─────────────────────────────────────────────────────────┐\n";
        if (success) {
            std::cout << "│  ★ KEY RECOVERY SUCCESSFUL! ★                          │\n";
            std::cout << "├─────────────────────────────────────────────────────────┤\n";
            std::cout << "│ Recovered Key: ";
            for (int i = 0; i < 16; i++) {
                std::cout << std::hex << std::setfill('0') << std::setw(2) << (int)recoveredKey[i];
            }
            std::cout << " │\n";
            std::cout << "│ Original Key:  ";
            for (int i = 0; i < 16; i++) {
                std::cout << std::hex << std::setfill('0') << std::setw(2) << (int)secretKey[i];
            }
            std::cout << std::dec << " │\n";
            
            // Check match
            bool match = true;
            for (int i = 0; i < 16; i++) {
                if (recoveredKey[i] != secretKey[i]) {
                    match = false;
                    break;
                }
            }
            
            if (match) {
                std::cout << "├─────────────────────────────────────────────────────────┤\n";
                std::cout << "│  ✓ PERFECT MATCH! The secret key has been recovered!   │\n";
            }
        } else {
            std::cout << "│  Key recovery incomplete                                │\n";
            std::cout << "│  Need more fault pairs (2 per column, 4 columns total)  │\n";
        }
        std::cout << "└─────────────────────────────────────────────────────────┘\n";
    }
    
    void cmdStatus() {
        std::cout << "\n┌─ Attack Status ─────────────────────────────────────────┐\n";
        std::cout << "│ Secret Key:     ";
        printHex(secretKey.data(), 16);
        
        if (hasCorrectCiphertext) {
            std::cout << "│ Last Plaintext: ";
            printHex(lastPlaintext.data(), 16);
            std::cout << "│ Correct CT:     ";
            printHex(lastCorrectCiphertext.data(), 16);
        } else {
            std::cout << "│ No encryption performed yet                            │\n";
        }
        
        std::cout << "├─────────────────────────────────────────────────────────┤\n";
        std::cout << "│ Collected Fault Pairs: " << collectedPairs.size() << "                              │\n";
        
        int pairsPerColumn[4] = {0, 0, 0, 0};
        for (const auto& p : collectedPairs) {
            pairsPerColumn[p.column]++;
        }
        
        for (int c = 0; c < 4; c++) {
            std::cout << "│   Column " << c << ": " << pairsPerColumn[c] << "/2 pairs";
            if (pairsPerColumn[c] >= 2) {
                std::cout << " ✓";
            }
            std::cout << "                                  │\n";
        }
        
        bool ready = true;
        for (int c = 0; c < 4; c++) {
            if (pairsPerColumn[c] < 2) ready = false;
        }
        
        std::cout << "├─────────────────────────────────────────────────────────┤\n";
        if (ready) {
            std::cout << "│ Status: READY for attack - run 'attack' command        │\n";
        } else {
            std::cout << "│ Status: Need more fault pairs before attack            │\n";
        }
        std::cout << "└─────────────────────────────────────────────────────────┘\n";
    }
    
    void cmdReset() {
        collectedPairs.clear();
        hasCorrectCiphertext = false;
        std::cout << "All collected fault data cleared.\n";
    }
    
    void cmdDemo() {
        std::cout << "\n╔═══════════════════════════════════════════════════════════════════╗\n";
        std::cout << "║  Automatic DFA Attack Demonstration                               ║\n";
        std::cout << "╚═══════════════════════════════════════════════════════════════════╝\n\n";
        
        // Set a known key
        std::cout << "Step 1: Setting secret key...\n";
        for (int i = 0; i < 16; i++) {
            secretKey[i] = i;  // 000102030405060708090a0b0c0d0e0f
        }
        aes.setKey(secretKey);
        keySet = true;
        std::cout << "  Key: ";
        printHex(secretKey.data(), 16);
        
        // Encrypt a plaintext
        std::cout << "\nStep 2: Encrypting reference plaintext...\n";
        lastPlaintext = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                         0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
        lastCorrectCiphertext = aes.encrypt(lastPlaintext);
        hasCorrectCiphertext = true;
        collectedPairs.clear();
        
        std::cout << "  Plaintext:  ";
        printHex(lastPlaintext.data(), 16);
        std::cout << "  Ciphertext: ";
        printHex(lastCorrectCiphertext.data(), 16);
        
        // Collect fault pairs
        std::cout << "\nStep 3: Collecting faulty ciphertexts (8 faults)...\n";
        uint8_t faultValues[] = {0x01, 0x42};
        
        for (int col = 0; col < 4; col++) {
            for (int f = 0; f < 2; f++) {
                AES::Block faulty = encryptWithFault(lastPlaintext, col, faultValues[f]);
                
                FaultPair pair;
                pair.correct = lastCorrectCiphertext;
                pair.faulty = faulty;
                pair.column = col;
                pair.faultValue = faultValues[f];
                collectedPairs.push_back(pair);
                
                std::cout << "  Fault Col=" << col << " Val=0x" << std::hex 
                          << (int)faultValues[f] << std::dec << ": ";
                
                // Show affected bytes (XOR diff)
                int nonZero = 0;
                for (int i = 0; i < 16; i++) {
                    if (lastCorrectCiphertext[i] != faulty[i]) nonZero++;
                }
                std::cout << nonZero << " bytes affected\n";
            }
        }
        
        // Run attack
        std::cout << "\nStep 4: Running DFA key recovery attack...\n";
        cmdDFAAttack();
    }
    
    void printHex(const uint8_t* data, int len) {
        for (int i = 0; i < len; i++) {
            std::cout << std::hex << std::setfill('0') << std::setw(2) << (int)data[i];
        }
        std::cout << std::dec << "\n";
    }
    
    bool hexToBytes(const std::string& hex, uint8_t* bytes, int len) {
        if (hex.length() != len * 2) return false;
        
        for (int i = 0; i < len; i++) {
            std::string byteStr = hex.substr(i * 2, 2);
            try {
                bytes[i] = std::stoul(byteStr, nullptr, 16);
            } catch (...) {
                return false;
            }
        }
        return true;
    }
};

int main(int argc, char* argv[]) {
    AESFaultSimulator sim;
    sim.run();
    return 0;
}
