#ifndef AES_MODULE_H
#define AES_MODULE_H

#include <systemc.h>
#include "aes.h"

// SystemC module wrapping AES encryption
SC_MODULE(AES_Module) {
    // Ports
    sc_in<bool> clk;
    sc_in<bool> reset;
    sc_in<bool> start;
    sc_out<bool> done;
    
    // Data ports (using sc_bv for bit vectors)
    sc_in<sc_bv<128>> plaintext_in;
    sc_in<sc_bv<128>> key_in;
    sc_out<sc_bv<128>> ciphertext_out;
    
    // Fault injection interface
    sc_in<bool> fault_enable;
    sc_in<sc_uint<4>> fault_round;      // Which round to inject fault (0-9)
    sc_in<sc_uint<4>> fault_byte;       // Which byte to corrupt (0-15)
    sc_in<sc_uint<8>> fault_value;      // XOR mask for fault injection
    sc_in<sc_uint<2>> fault_stage;      // 0=SubBytes, 1=ShiftRows, 2=MixColumns, 3=AddRoundKey
    
    // Debug signals
    sc_out<sc_uint<4>> current_round_out;
    sc_signal<bool> fault_injected;
    
    // Constructor
    SC_CTOR(AES_Module) {
        SC_CTHREAD(encrypt_process, clk.pos());
        reset_signal_is(reset, true);
    }
    
    // Expose AES for external fault injection
    AES& getAES() { return aes; }

private:
    AES aes;
    
    void encrypt_process();
    void inject_fault(int round, int stage);
    
    // Convert between SystemC types and AES types
    AES::Block bv_to_block(const sc_bv<128>& bv);
    AES::Key bv_to_key(const sc_bv<128>& bv);
    sc_bv<128> block_to_bv(const AES::Block& block);
};

#endif // AES_MODULE_H
