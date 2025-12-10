#include "fault_injector.h"

void FaultInjector::control_process() {
    if (reset.read()) {
        fault_trigger.write(false);
        fault_active.write(false);
        fault_count.write(0);
        internalFaultCount = 0;
        return;
    }
    
    if (enable.read()) {
        fault_trigger.write(true);
        fault_active.write(true);
        fault_round_out.write(target_round.read());
        fault_byte_out.write(target_byte.read());
        fault_stage_out.write(target_stage.read());
        internalFaultCount++;
        fault_count.write(internalFaultCount);
    } else {
        fault_trigger.write(false);
        fault_active.write(false);
    }
}

void FaultInjector::generate_fault_value() {
    FaultType type = static_cast<FaultType>(fault_type_in.read().to_uint());
    uint8_t mask = generateFaultMask(type);
    fault_value_out.write(mask);
}

uint8_t FaultInjector::generateFaultMask(FaultType type) {
    switch (type) {
        case FaultType::NONE:
            return 0x00;
            
        case FaultType::BIT_FLIP: {
            // Single random bit flip
            int bit = dist(rng) % 8;
            return 1 << bit;
        }
        
        case FaultType::BYTE_CORRUPTION:
            // Random byte value (non-zero)
            return dist(rng) | 0x01;
            
        case FaultType::STUCK_AT_ZERO:
            return 0x00;  // Will be handled specially
            
        case FaultType::STUCK_AT_ONE:
            return 0xFF;  // Will be handled specially
            
        case FaultType::RANDOM_XOR:
            return dist(rng);
            
        default:
            return 0x00;
    }
}

void FaultInjector::configureFault(FaultType type, int round, int byte, FaultStage stage) {
    currentFaultType = type;
}

// DFA Analyzer implementation
void DFAAnalyzer::capture_process() {
    if (reset.read()) {
        pairs.clear();
        pairs_collected.write(0);
        analysis_ready.write(false);
        return;
    }
    
    if (capture.read()) {
        CiphertextPair pair;
        pair.correct = correct_ciphertext.read();
        pair.faulty = faulty_ciphertext.read();
        pairs.push_back(pair);
        pairs_collected.write(pairs.size());
        
        // Need at least 2 pairs for basic DFA
        if (pairs.size() >= 2) {
            analysis_ready.write(true);
        }
    }
}
