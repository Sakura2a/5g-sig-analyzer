cmake_minimum_required(VERSION 3.16)
project(5g_sig_analyzer C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(ENABLE_ASAN "Enable AddressSanitizer and UndefinedBehaviorSanitizer" ON)
option(USE_ASN1C_BACKEND "Use external asn1c backend for S1AP/NGAP decoding" OFF)

add_compile_options(-Wall -Wextra -Wshadow -Wformat=2)

if(ENABLE_ASAN)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1)
    add_link_options(-fsanitize=address,undefined)
endif()

add_library(sig_core STATIC
    src/pcap_reader.c
    src/frag_cache.c
    src/sctp_parser.c
    src/s1ap_ngap_decoder.c
    src/topo_export.c
    src/topo_html.c
)
if(UNIX)
    target_sources(sig_core PRIVATE src/http_server.c)
    target_compile_definitions(sig_core PUBLIC HAVE_POSIX_HTTP)
endif()
target_include_directories(sig_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
if(USE_ASN1C_BACKEND)
    target_compile_definitions(sig_core PUBLIC USE_ASN1C_BACKEND)
endif()

add_executable(lr_offline_tool src/main.c)
target_link_libraries(lr_offline_tool PRIVATE sig_core)

enable_testing()

add_executable(test_pcap_reader tests/test_pcap_reader.c)
target_link_libraries(test_pcap_reader PRIVATE sig_core)
target_compile_options(test_pcap_reader PRIVATE -UNDEBUG)
add_test(NAME batch1_pcap_reader COMMAND test_pcap_reader)

add_executable(test_sctp_parser tests/test_sctp_parser.c)
target_link_libraries(test_sctp_parser PRIVATE sig_core)
target_compile_options(test_sctp_parser PRIVATE -UNDEBUG)
add_test(NAME batch2_sctp_parser COMMAND test_sctp_parser)

add_executable(test_s1ap_ngap_decoder tests/test_s1ap_ngap_decoder.c)
target_link_libraries(test_s1ap_ngap_decoder PRIVATE sig_core)
target_compile_options(test_s1ap_ngap_decoder PRIVATE -UNDEBUG)
add_test(NAME batch3_s1ap_ngap_decoder COMMAND test_s1ap_ngap_decoder)

add_executable(test_topo_export tests/test_topo_export.c)
target_link_libraries(test_topo_export PRIVATE sig_core)
target_compile_options(test_topo_export PRIVATE -UNDEBUG)
add_test(NAME batch5_topo_export COMMAND test_topo_export)

add_executable(test_frag_cache tests/test_frag_cache.c)
target_link_libraries(test_frag_cache PRIVATE sig_core)
target_compile_options(test_frag_cache PRIVATE -UNDEBUG)
add_test(NAME batch6_frag_cache COMMAND test_frag_cache)

add_executable(test_topo_html tests/test_topo_html.c)
target_link_libraries(test_topo_html PRIVATE sig_core)
target_compile_options(test_topo_html PRIVATE -UNDEBUG)
add_test(NAME batch7_topo_html COMMAND test_topo_html)

find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_FOUND)
    add_test(
        NAME batch4_gen_pcap
        COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/gen_test_pcap.py
                --out ${CMAKE_CURRENT_BINARY_DIR}/demo.pcap
    )
    add_test(
        NAME batch4_cli_analyze
        COMMAND $<TARGET_FILE:lr_offline_tool> --analyze ${CMAKE_CURRENT_BINARY_DIR}/demo.pcap
                --out ${CMAKE_CURRENT_BINARY_DIR}/topo.json
    )
    set_tests_properties(batch4_cli_analyze PROPERTIES DEPENDS batch4_gen_pcap)

    add_test(
        NAME batch4_cli_replay_frame
        COMMAND $<TARGET_FILE:lr_offline_tool> --replay-frame 3 ${CMAKE_CURRENT_BINARY_DIR}/demo.pcap
    )
    set_tests_properties(batch4_cli_replay_frame PROPERTIES DEPENDS batch4_gen_pcap)

    add_test(
        NAME batch4_cli_proto_s1ap
        COMMAND $<TARGET_FILE:lr_offline_tool> --analyze ${CMAKE_CURRENT_BINARY_DIR}/demo.pcap
                --proto s1ap --out ${CMAKE_CURRENT_BINARY_DIR}/s1ap.json
    )
    set_tests_properties(batch4_cli_proto_s1ap PROPERTIES DEPENDS batch4_gen_pcap)

    add_test(
        NAME batch4_cli_errors_only
        COMMAND $<TARGET_FILE:lr_offline_tool> --analyze ${CMAKE_CURRENT_BINARY_DIR}/demo.pcap
                --errors-only --out ${CMAKE_CURRENT_BINARY_DIR}/errors.json
    )
    set_tests_properties(batch4_cli_errors_only PROPERTIES DEPENDS batch4_gen_pcap)

    add_test(
        NAME batch4_cli_malformed_frame8
        COMMAND $<TARGET_FILE:lr_offline_tool> --replay-frame 8 ${CMAKE_CURRENT_BINARY_DIR}/demo.pcap
    )
    set_tests_properties(batch4_cli_malformed_frame8 PROPERTIES DEPENDS batch4_gen_pcap WILL_FAIL TRUE)

    add_test(
        NAME batch8_cli_analyze_dir
        COMMAND $<TARGET_FILE:lr_offline_tool> --analyze-dir ${CMAKE_CURRENT_BINARY_DIR}
                --out ${CMAKE_CURRENT_BINARY_DIR}/dir_topo.json
    )
    set_tests_properties(batch8_cli_analyze_dir PROPERTIES DEPENDS batch4_gen_pcap)
endif()
