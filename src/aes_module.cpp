#include "aes_module.h"

AES::Block AES_Module::bv_to_block(const sc_bv<128>& bv) {
    AES::Block block;
    for (int i = 0; i < 16; i++) {
        block[i] = bv.range(127 - i*8, 120 - i*8).to_uint();
    }
    return block;
}

AES::Key AES_Module::bv_to_key(const sc_bv<128>& bv) {
    AES::Key key;
    for (int i = 0; i < 16; i++) {
        key[i] = bv.range(127 - i*8, 120 - i*8).to_uint();
    }
    return key;
}

sc_bv<128> AES_Module::block_to_bv(const AES::Block& block) {
    sc_bv<128> bv;
    for (int i = 0; i < 16; i++) {
        bv.range(127 - i*8, 120 - i*8) = block[i];
    }
    return bv;
}

void AES_Module::inject_fault(int round, int stage) {
    if (!fault_enable.read()) return;
    
    if (fault_round.read() == round && fault_stage.read() == stage) {
        int byte_idx = fault_byte.read();
        uint8_t mask = fault_value.read();
        
        // Convert byte index to state coordinates
        int col = byte_idx / 4;
        int row = byte_idx % 4;
        
        // XOR the fault mask into the state
        auto& state = aes.getState();
        state[row][col] ^= mask;
        
        fault_injected.write(true);
        
        std::cout << sc_time_stamp() << " [FAULT] Injected at round " << round 
                  << ", stage " << stage << ", byte " << byte_idx 
                  << ", mask 0x" << std::hex << (int)mask << std::dec << std::endl;
    }
}

void AES_Module::encrypt_process() {
    // Reset
    done.write(false);
    ciphertext_out.write(0);
    current_round_out.write(0);
    fault_injected.write(false);
    
    wait();
    
    while (true) {
        // Wait for start signal
        while (!start.read()) {
            wait();
        }
        
        done.write(false);
        fault_injected.write(false);
        
        // Load key and plaintext
        AES::Key key = bv_to_key(key_in.read());
        AES::Block plaintext = bv_to_block(plaintext_in.read());
        
        aes.setKey(key);
        
        // Convert plaintext to state
        auto& state = aes.getState();
        for (int i = 0; i < 4; i++) {
            for (int j = 0; j < 4; j++) {
                state[j][i] = plaintext[i*4 + j];
            }
        }
        
        // Initial AddRoundKey
        current_round_out.write(0);
        aes.addRoundKey(0);
        inject_fault(0, 3);  // After AddRoundKey
        wait();
        
        // Main rounds 1-9
        for (int round = 1; round < 10; round++) {
            current_round_out.write(round);
            
            aes.subBytes();
            inject_fault(round, 0);  // After SubBytes
            wait();
            
            aes.shiftRows();
            inject_fault(round, 1);  // After ShiftRows
            wait();
            
            aes.mixColumns();
            inject_fault(round, 2);  // After MixColumns
            wait();
            
            aes.addRoundKey(round);
            inject_fault(round, 3);  // After AddRoundKey
            wait();
        }
        
        // Final round (no MixColumns)
        current_round_out.write(10);
        
        aes.subBytes();
        inject_fault(10, 0);  // After SubBytes
        wait();
        
        aes.shiftRows();
        inject_fault(10, 1);  // After ShiftRows
        wait();
        
        aes.addRoundKey(10);
        inject_fault(10, 3);  // After AddRoundKey
        wait();
        
        // Output ciphertext
        AES::Block ciphertext;
        for (int i = 0; i < 4; i++) {
            for (int j = 0; j < 4; j++) {
                ciphertext[i*4 + j] = state[j][i];
            }
        }
        
        ciphertext_out.write(block_to_bv(ciphertext));
        done.write(true);
        wait();
        
        // Wait for start to go low before accepting new encryption
        while (start.read()) {
            wait();
        }
    }
}
