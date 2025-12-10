#ifndef AES_MODULE_H
#define AES_MODULE_H

#include <systemc.h>
#include "aes.h"

SC_MODULE(AES_Module) {
    // Ports
    sc_in<bool> clk;
    sc_in<bool> reset;
    sc_in<bool> start;
    sc_out<bool> done;

    sc_in<sc_bv<128>> plaintext_in;
    sc_in<sc_bv<128>> key_in;
    sc_out<sc_bv<128>> ciphertext_out;

    sc_in<bool> fault_enable;
    sc_in<sc_uint<4>> fault_round;
    sc_in<sc_uint<4>> fault_byte;
    sc_in<sc_uint<8>> fault_value;
    sc_in<sc_uint<2>> fault_stage;

    sc_out<sc_uint<4>> current_round_out;
    sc_signal<bool> fault_injected;

    SC_CTOR(AES_Module) {
        SC_CTHREAD(encrypt_process, clk.pos());
        reset_signal_is(reset, true);
    }

    AES& getAES() { return aes; }

private:
    AES aes;

    void encrypt_process();
    void inject_fault(int round, int stage);

    AES::Block bv_to_block(const sc_bv<128>& bv);
    AES::Key bv_to_key(const sc_bv<128>& bv);
    sc_bv<128> block_to_bv(const AES::Block& block);
};

#endif // AES_MODULE_H
