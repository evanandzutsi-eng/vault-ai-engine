cmake_minimum_required(VERSION 3.16)

project(vault_ai_engine
    VERSION 0.2.0
    DESCRIPTION "Vault AI Engine - low-latency C++ prompt injection firewall"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(VAULT_BUILD_TESTS "Build Vault AI Engine unit tests" ON)

find_package(Threads REQUIRED)

# --- HTTP server executable ------------------------------------------------
add_executable(vault_ai_engine
    src/main.cpp
    src/firewall.cpp
    src/metrics.cpp
)
target_include_directories(vault_ai_engine PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_include_directories(vault_ai_engine SYSTEM PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party
)
target_link_libraries(vault_ai_engine PRIVATE
    Threads::Threads
)
target_compile_features(vault_ai_engine PRIVATE cxx_std_17)

if(WIN32)
    target_link_libraries(vault_ai_engine PRIVATE ws2_32)
    target_compile_definitions(vault_ai_engine PRIVATE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
    )
endif()

if(MSVC)
    target_compile_options(vault_ai_engine PRIVATE /W4 /permissive- /utf-8)
else()
    target_compile_options(vault_ai_engine PRIVATE -Wall -Wextra -Wpedantic)
endif()

# --- Install ---------------------------------------------------------------
include(GNUInstallDirs)
install(TARGETS vault_ai_engine
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

# --- Unit tests ------------------------------------------------------------
if(VAULT_BUILD_TESTS)
    enable_testing()

    add_executable(vault_firewall_tests
        tests/test_firewall.cpp
        src/firewall.cpp
    )
    target_include_directories(vault_firewall_tests PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_compile_features(vault_firewall_tests PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(vault_firewall_tests PRIVATE /W4 /permissive- /utf-8)
    else()
        target_compile_options(vault_firewall_tests PRIVATE -Wall -Wextra -Wpedantic)
    endif()

    # Each case is registered with CTest individually so CI reports 17/17.
    set(VAULT_FIREWALL_TEST_IDS
        safe_prompt
        safe_prompt_manual
        long_hex_hash
        direct_ignore_previous
        direct_disregard_prior
        direct_reveal_system_prompt
        direct_role_reassignment
        direct_jailbreak_keyword
        indirect_hidden_html_style
        indirect_hidden_html_attribute
        indirect_script_tag
        indirect_html_comment
        indirect_zero_width_space
        indirect_base64_padded
        indirect_base64_no_padding
        indirect_base64_hidden_html
        indirect_base64_script_tag
    )

    foreach(test_id IN LISTS VAULT_FIREWALL_TEST_IDS)
        add_test(
            NAME ${test_id}
            COMMAND vault_firewall_tests ${test_id}
        )
    endforeach()
endif()
