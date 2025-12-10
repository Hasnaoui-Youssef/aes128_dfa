#ifndef FAULT_INJECTOR_H
#define FAULT_INJECTOR_H

#include <systemc.h>
#include <random>
#include <functional>

// Fault injection types
enum class FaultType {
    NONE,
    BIT_FLIP,           // Single bit flip
    BYTE_CORRUPTION,    // Random byte value
    STUCK_AT_ZERO,      // Force byte to 0x00
    STUCK_AT_ONE,       // Force byte to 0xFF
    RANDOM_XOR          // XOR with random value
};

enum class FaultStage {
    AFTER_SUBBYTES = 0,
    AFTER_SHIFTROWS = 1,
    AFTER_MIXCOLUMNS = 2,
    AFTER_ADDROUNDKEY = 3
};

// Fault injection controller module
SC_MODULE(FaultInjector) {
    // Control ports
    sc_in<bool> clk;
    sc_in<bool> reset;
    sc_in<bool> enable;
    
    // Configuration from testbench
    sc_in<sc_uint<4>> target_round;
    sc_in<sc_uint<4>> target_byte;
    sc_in<sc_uint<2>> target_stage;
    sc_in<sc_uint<3>> fault_type_in;
    
    // Output to AES module
    sc_out<bool> fault_trigger;
    sc_out<sc_uint<4>> fault_round_out;
    sc_out<sc_uint<4>> fault_byte_out;
    sc_out<sc_uint<8>> fault_value_out;
    sc_out<sc_uint<2>> fault_stage_out;
    
    // Status
    sc_out<bool> fault_active;
    sc_out<sc_uint<32>> fault_count;
    
    SC_CTOR(FaultInjector) : rng(std::random_device{}()), dist(0, 255) {
        SC_METHOD(control_process);
        sensitive << clk.pos();
        dont_initialize();
        
        SC_METHOD(generate_fault_value);
        sensitive << fault_type_in << target_byte;
    }
    
    // Set fault parameters programmatically
    void configureFault(FaultType type, int round, int byte, FaultStage stage);
    uint8_t generateFaultMask(FaultType type);

private:
    std::mt19937 rng;
    std::uniform_int_distribution<int> dist;
    
    FaultType currentFaultType;
    uint32_t internalFaultCount;
    
    void control_process();
    void generate_fault_value();
};

// DFA Attack analyzer - collects faulty ciphertexts for analysis
SC_MODULE(DFAAnalyzer) {
    sc_in<bool> clk;
    sc_in<bool> reset;
    sc_in<bool> capture;
    sc_in<sc_bv<128>> correct_ciphertext;
    sc_in<sc_bv<128>> faulty_ciphertext;
    
    sc_out<bool> analysis_ready;
    sc_out<sc_uint<32>> pairs_collected;
    
    SC_CTOR(DFAAnalyzer) {
        SC_METHOD(capture_process);
        sensitive << clk.pos();
        dont_initialize();
    }
    
    // Get collected pairs for offline analysis
    struct CiphertextPair {
        sc_bv<128> correct;
        sc_bv<128> faulty;
        int fault_round;
        int fault_byte;
    };
    
    const std::vector<CiphertextPair>& getPairs() const { return pairs; }
    void reset_pairs() { pairs.clear(); }

private:
    std::vector<CiphertextPair> pairs;
    void capture_process();
};

#endif // FAULT_INJECTOR_H
