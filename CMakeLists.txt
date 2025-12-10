cmake_minimum_required(VERSION 3.0)
project(AESFaultInjection)

if(NOT CMAKE_BUILD_TYPE)
    set(default_build_type "Debug")
    message(STATUS "Set the build type to `${default_build_type}` as none was specified.")
    set(CMAKE_BUILD_TYPE ${default_build_type} CACHE STRING "Choose the build type." FORCE)
    set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS
    "Debug" "Release" "MinSizeRel" "RelWithDebInfo")
endif()
message(STATUS "AESFaultInjection Build Type: ${CMAKE_BUILD_TYPE}")

# Set cmake to export compile_commands.json
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
# Set the version for myProject
set(AESFaultInjection_Version_Major 0)
set(AESFaultInjection_Version_Minor 1)
set(AESFaultInjection_Version_Patch 0)
set(AESFaultInjection_Version_Status "-dev")
set(PROJECT_VERSION
    "${AESFaultInjection_Version_Major}.${AESFaultInjection_Version_Minor}.${AESFaultInjection_Version_Patch}${AESFaultInjection_Version_Status}"
)
message(STATUS "${PROJECT_NAME} version: ${PROJECT_VERSION}")


set(SYSTEMC_INCLUDE_DIR $ENV{SYSTEMC_HOME}/include)
set(SYSTEMC_LIB_DIR $ENV{SYSTEMC_HOME}/lib)


add_executable(fault_injection 
    main.cpp
    src/aes.cpp
    src/aes_module.cpp
    src/fault_injector.cpp
    src/dfa_attack.cpp
)
target_include_directories(fault_injection PRIVATE ${SYSTEMC_INCLUDE_DIR} ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(fault_injection ${SYSTEMC_LIB_DIR}/libsystemc.so)

# Interactive CLI application (no SystemC dependency)
add_executable(aes_attack_cli
    interactive.cpp
    src/aes.cpp
    src/dfa_attack.cpp
)
target_include_directories(aes_attack_cli PRIVATE ${CMAKE_SOURCE_DIR}/include)

