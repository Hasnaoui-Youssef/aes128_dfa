#include <systemc.h>
#include <iostream>
#include <iomanip>
#include "aes.h"
#include "aes_module.h"
#include "fault_injector.h"
#include "dfa_attack.h"

// Testbench module with enhanced tracing
SC_MODULE(Testbench) {
    // Signals to AES module
    sc_clock clk;
    sc_signal<bool> reset;
    sc_signal<bool> start;
    sc_signal<bool> done;
    sc_signal<sc_bv<128>> plaintext;
    sc_signal<sc_bv<128>> key;
    sc_signal<sc_bv<128>> ciphertext;
    
    // Fault injection signals
    sc_signal<bool> fault_enable;
    sc_signal<sc_uint<4>> fault_round;
    sc_signal<sc_uint<4>> fault_byte;
    sc_signal<sc_uint<8>> fault_value;
    sc_signal<sc_uint<2>> fault_stage;
    sc_signal<sc_uint<4>> current_round;
    
    // Enhanced trace signals for waveform analysis
    sc_signal<sc_bv<128>> correct_ct_trace;
    sc_signal<sc_bv<128>> faulty_ct_trace;
    sc_signal<sc_bv<128>> diff_trace;
    sc_signal<bool> attack_phase;
    sc_signal<sc_uint<8>> attack_progress;
    sc_signal<bool> key_recovered;
    sc_signal<sc_uint<4>> fault_column;
    sc_signal<sc_uint<32>> key_candidates_count;
    
    // State byte traces (first 4 bytes for visibility)
    sc_signal<sc_uint<8>> state_byte_0;
    sc_signal<sc_uint<8>> state_byte_1;
    sc_signal<sc_uint<8>> state_byte_2;
    sc_signal<sc_uint<8>> state_byte_3;
    
    // Module instances
    AES_Module* aes_dut;
    
    SC_CTOR(Testbench) : clk("clk", 10, SC_NS) {
        // Instantiate AES module
        aes_dut = new AES_Module("aes_dut");
        aes_dut->clk(clk);
        aes_dut->reset(reset);
        aes_dut->start(start);
        aes_dut->done(done);
        aes_dut->plaintext_in(plaintext);
        aes_dut->key_in(key);
        aes_dut->ciphertext_out(ciphertext);
        aes_dut->fault_enable(fault_enable);
        aes_dut->fault_round(fault_round);
        aes_dut->fault_byte(fault_byte);
        aes_dut->fault_value(fault_value);
        aes_dut->fault_stage(fault_stage);
        aes_dut->current_round_out(current_round);
        
        SC_THREAD(test_process);
        
        // State monitoring thread
        SC_METHOD(monitor_state);
        sensitive << clk;
        dont_initialize();
    }
    
    ~Testbench() {
        delete aes_dut;
    }
    
    void monitor_state() {
        // Extract state bytes for tracing
        auto& state = aes_dut->getAES().getState();
        state_byte_0.write(state[0][0]);
        state_byte_1.write(state[1][0]);
        state_byte_2.write(state[2][0]);
        state_byte_3.write(state[3][0]);
    }
    
    void print_hex(const char* label, const sc_bv<128>& data) {
        std::cout << label << ": ";
        for (int i = 0; i < 16; i++) {
            std::cout << std::hex << std::setfill('0') << std::setw(2) 
                      << data.range(127 - i*8, 120 - i*8).to_uint();
        }
        std::cout << std::dec << std::endl;
    }
    
    void print_block(const char* label, const DFAAttack::Block& block) {
        std::cout << label << ": ";
        for (int i = 0; i < 16; i++) {
            std::cout << std::hex << std::setfill('0') << std::setw(2) << (int)block[i];
        }
        std::cout << std::dec << std::endl;
    }
    
    DFAAttack::Block bv_to_block(const sc_bv<128>& bv) {
        DFAAttack::Block block;
        for (int i = 0; i < 16; i++) {
            block[i] = bv.range(127 - i*8, 120 - i*8).to_uint();
        }
        return block;
    }
    
    void test_process() {
        // Initialize signals
        reset.write(true);
        start.write(false);
        fault_enable.write(false);
        fault_round.write(0);
        fault_byte.write(0);
        fault_value.write(0);
        fault_stage.write(0);
        attack_phase.write(false);
        attack_progress.write(0);
        key_recovered.write(false);
        fault_column.write(0);
        key_candidates_count.write(0);
        correct_ct_trace.write(0);
        faulty_ct_trace.write(0);
        diff_trace.write(0);
        
        wait(100, SC_NS);
        reset.write(false);
        wait(20, SC_NS);
        
        std::cout << "\n" << std::string(60, '=') << std::endl;
        std::cout << "   AES-128 Differential Fault Analysis Attack Simulation" << std::endl;
        std::cout << std::string(60, '=') << "\n" << std::endl;
        
        // Test vector (NIST FIPS-197 example)
        sc_bv<128> test_plaintext = "0x00112233445566778899aabbccddeeff";
        sc_bv<128> test_key = "0x000102030405060708090a0b0c0d0e0f";
        
        plaintext.write(test_plaintext);
        key.write(test_key);
        
        // =============================================
        // Phase 1: Get correct ciphertext
        // =============================================
        std::cout << "╔══════════════════════════════════════════════════════════╗" << std::endl;
        std::cout << "║  PHASE 1: Normal Encryption (Reference)                  ║" << std::endl;
        std::cout << "╚══════════════════════════════════════════════════════════╝" << std::endl;
        
        print_hex("Plaintext     ", test_plaintext);
        print_hex("Secret Key    ", test_key);
        std::cout << "(Attacker does NOT know the key)\n" << std::endl;
        
        attack_phase.write(false);
        fault_enable.write(false);
        start.write(true);
        wait(20, SC_NS);
        start.write(false);
        
        while (!done.read()) wait(10, SC_NS);
        
        sc_bv<128> correct_ciphertext = ciphertext.read();
        correct_ct_trace.write(correct_ciphertext);
        print_hex("Ciphertext    ", correct_ciphertext);
        std::cout << "Expected      : 69c4e0d86a7b0430d8cdb78070b4c55a" << std::endl;
        
        wait(100, SC_NS);
        
        // =============================================
        // Phase 2: DFA Attack - Collect faulty ciphertexts
        // =============================================
        std::cout << "\n╔══════════════════════════════════════════════════════════╗" << std::endl;
        std::cout << "║  PHASE 2: Differential Fault Analysis Attack             ║" << std::endl;
        std::cout << "╚══════════════════════════════════════════════════════════╝" << std::endl;
        std::cout << "\nAttack Strategy: Inject single-byte faults after Round 8" << std::endl;
        std::cout << "MixColumns operation. This affects 4 bytes in the ciphertext" << std::endl;
        std::cout << "in a predictable pattern based on the MixColumns matrix.\n" << std::endl;
        
        attack_phase.write(true);
        DFAAttack dfa;
        
        // Fault injection parameters for DFA attack
        // Target: After round 8 MixColumns (before round 9)
        fault_round.write(8);
        fault_stage.write(2);  // After MixColumns
        fault_enable.write(true);
        
        // Collect fault pairs for all 4 columns (2 pairs each for redundancy)
        int pair_count = 0;
        uint8_t fault_masks[] = {0x01, 0x42, 0x83, 0xC4};  // Different fault values
        
        for (int col = 0; col < 4; col++) {
            std::cout << "--- Attacking Column " << col << " ---" << std::endl;
            fault_column.write(col);
            
            for (int pair = 0; pair < 2; pair++) {
                fault_byte.write(col * 4);  // First byte of column
                fault_value.write(fault_masks[pair]);
                
                start.write(true);
                wait(20, SC_NS);
                start.write(false);
                
                while (!done.read()) wait(10, SC_NS);
                
                sc_bv<128> faulty_ct = ciphertext.read();
                faulty_ct_trace.write(faulty_ct);
                
                sc_bv<128> diff = correct_ciphertext ^ faulty_ct;
                diff_trace.write(diff);
                
                std::cout << "  Pair " << pair + 1 << " (fault=0x" << std::hex 
                          << (int)fault_masks[pair] << std::dec << "):" << std::endl;
                print_hex("    Faulty CT ", faulty_ct);
                print_hex("    XOR Diff  ", diff);
                
                // Add to DFA analyzer
                dfa.addPair(bv_to_block(correct_ciphertext), 
                           bv_to_block(faulty_ct), col);
                
                pair_count++;
                attack_progress.write(pair_count * 12);  // Progress percentage
                key_candidates_count.write(pair_count);
                
                wait(50, SC_NS);
            }
            std::cout << std::endl;
        }
        
        // =============================================
        // Phase 3: Key Recovery
        // =============================================
        std::cout << "╔══════════════════════════════════════════════════════════╗" << std::endl;
        std::cout << "║  PHASE 3: Key Recovery from Fault Analysis               ║" << std::endl;
        std::cout << "╚══════════════════════════════════════════════════════════╝" << std::endl;
        
        attack_progress.write(90);
        
        DFAAttack::Block recovered_key;
        bool success = dfa.recoverKey(recovered_key);
        
        if (success) {
            key_recovered.write(true);
            attack_progress.write(100);
            
            std::cout << "\n*** KEY RECOVERY SUCCESSFUL! ***\n" << std::endl;
            print_block("Recovered Key ", recovered_key);
            std::cout << "Original Key  : 000102030405060708090a0b0c0d0e0f" << std::endl;
            
            // Verify
            bool match = true;
            uint8_t original_key[] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
                                      0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f};
            for (int i = 0; i < 16; i++) {
                if (recovered_key[i] != original_key[i]) {
                    match = false;
                    break;
                }
            }
            
            if (match) {
                std::cout << "\n✓ PERFECT MATCH! Attack fully successful!" << std::endl;
            } else {
                std::cout << "\n≈ Partial recovery (more faults may be needed)" << std::endl;
            }
        } else {
            std::cout << "\nKey recovery incomplete - need more fault pairs" << std::endl;
        }
        
        wait(200, SC_NS);
        
        // =============================================
        // Phase 4: Verification - Encrypt with recovered key
        // =============================================
        std::cout << "\n╔══════════════════════════════════════════════════════════╗" << std::endl;
        std::cout << "║  PHASE 4: Attack Verification                            ║" << std::endl;
        std::cout << "╚══════════════════════════════════════════════════════════╝" << std::endl;
        
        // Use the software AES to verify
        AES verifier;
        AES::Key recovered_aes_key;
        for (int i = 0; i < 16; i++) {
            recovered_aes_key[i] = recovered_key[i];
        }
        verifier.setKey(recovered_aes_key);
        
        AES::Block pt = {0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
                         0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff};
        AES::Block ct = verifier.encrypt(pt);
        
        std::cout << "\nUsing recovered key to encrypt test plaintext:" << std::endl;
        print_block("Plaintext     ", pt);
        print_block("Encrypted     ", ct);
        std::cout << "Expected      : 69c4e0d86a7b0430d8cdb78070b4c55a" << std::endl;
        
        wait(100, SC_NS);
        
        std::cout << "\n" << std::string(60, '=') << std::endl;
        std::cout << "   Simulation Complete - VCD trace saved to aes_fault_trace.vcd" << std::endl;
        std::cout << std::string(60, '=') << std::endl;
        
        sc_stop();
    }
};

int sc_main(int argc, char* argv[]) {
    std::cout << "Starting AES DFA Attack Simulation..." << std::endl;
    std::cout << "VCD trace will be written to: aes_fault_trace.vcd\n" << std::endl;
    
    Testbench tb("testbench");
    
    // Create comprehensive VCD trace file
    sc_trace_file* tf = sc_create_vcd_trace_file("aes_fault_trace");
    tf->set_time_unit(1, SC_NS);
    
    // Clock and control signals
    sc_trace(tf, tb.clk, "clk");
    sc_trace(tf, tb.reset, "reset");
    sc_trace(tf, tb.start, "start");
    sc_trace(tf, tb.done, "done");
    
    // Data signals
    sc_trace(tf, tb.plaintext, "plaintext");
    sc_trace(tf, tb.key, "secret_key");
    sc_trace(tf, tb.ciphertext, "ciphertext");
    
    // AES internal state
    sc_trace(tf, tb.current_round, "aes_round");
    sc_trace(tf, tb.state_byte_0, "state_byte_0");
    sc_trace(tf, tb.state_byte_1, "state_byte_1");
    sc_trace(tf, tb.state_byte_2, "state_byte_2");
    sc_trace(tf, tb.state_byte_3, "state_byte_3");
    
    // Fault injection signals
    sc_trace(tf, tb.fault_enable, "fault_enable");
    sc_trace(tf, tb.fault_round, "fault_target_round");
    sc_trace(tf, tb.fault_byte, "fault_target_byte");
    sc_trace(tf, tb.fault_value, "fault_xor_mask");
    sc_trace(tf, tb.fault_stage, "fault_stage");
    
    // Attack analysis signals
    sc_trace(tf, tb.attack_phase, "attack_in_progress");
    sc_trace(tf, tb.attack_progress, "attack_progress_pct");
    sc_trace(tf, tb.key_recovered, "key_recovered");
    sc_trace(tf, tb.fault_column, "attack_target_column");
    sc_trace(tf, tb.key_candidates_count, "collected_pairs");
    
    // Ciphertext comparison
    sc_trace(tf, tb.correct_ct_trace, "correct_ciphertext");
    sc_trace(tf, tb.faulty_ct_trace, "faulty_ciphertext");
    sc_trace(tf, tb.diff_trace, "ciphertext_difference");
    
    sc_start();
    
    sc_close_vcd_trace_file(tf);
    
    std::cout << "\nVCD trace file 'aes_fault_trace.vcd' created successfully." << std::endl;
    std::cout << "Open with GTKWave or similar waveform viewer to analyze the attack." << std::endl;
    
    return 0;
}
