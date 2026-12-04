cmake_minimum_required(VERSION 3.16)
project(casvfs VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Build options
option(CASVFS_BUILD_SHARED "Build shared library (.so / .dll / .dylib)" ON)
option(CASVFS_BUILD_STATIC "Build static library (.a / .lib)" ON)
option(CASVFS_BUILD_TOOLS  "Build offline casvfs_ingest and casvfs_cli tools" ON)
option(CASVFS_BUILD_TESTS  "Build unit and end-to-end tests" ON)
# zstd is the wire default: the packer writes zstd chunks and zstd sub-manifest images, and a
# reader without it cannot even open an envelope. So it is ON unless asked off - the old OFF
# default produced clients that failed on every current pack with a message about shard
# manifests. Turning it off still builds: those clients write and read LZ77 only, which is what
# a platform with no zstd available (and no packs from this pipeline) would want.
option(CASVFS_USE_ZSTD     "Use zstd as the chunk and manifest codec (LZ77 decode stays available)" ON)

# Hide internal symbols by default on POSIX/Android/iOS/macOS so only CASVFS_API C ABI is exported
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

set(CASVFS_SOURCES
    src/crypto.cpp
    src/fastcdc.cpp
    src/codec.cpp
    src/manifest.cpp
    src/overlay.cpp
    src/root_manifest.cpp
    src/subscriptions.cpp
    src/volume_store.cpp
    src/vfs.cpp
    src/ingest.cpp
    src/casvfs_c.cpp
)

find_package(Threads REQUIRED)

set(CASVFS_EXTRA_LIBS Threads::Threads)
set(CASVFS_EXTRA_DEFS "")

if(CASVFS_USE_ZSTD)
    # A zstd built for MSVC ships in third_party/msvc-zstd (v1.5.7, static, x64). Prefer it when
    # building with MSVC: MSYS2/distro zstd is built against another C runtime and MSVC cannot
    # include its headers (the corecrt.h check below exists precisely for that). Without this,
    # every MSVC user had to pass -Dzstd_DIR by hand or configure with zstd off.
    if(MSVC AND NOT zstd_DIR AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/msvc-zstd/lib/cmake/zstd/zstdConfig.cmake")
        set(zstd_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/msvc-zstd/lib/cmake/zstd"
            CACHE PATH "zstd package for MSVC (bundled)" FORCE)
    endif()
    find_package(zstd QUIET)
    set(CASVFS_ZSTD_INCLUDES "")
    if(TARGET zstd::libzstd_static)
        list(APPEND CASVFS_EXTRA_LIBS zstd::libzstd_static)
        get_target_property(CASVFS_ZSTD_INCLUDES zstd::libzstd_static
                            INTERFACE_INCLUDE_DIRECTORIES)
    elseif(TARGET zstd::libzstd_shared)
        list(APPEND CASVFS_EXTRA_LIBS zstd::libzstd_shared)
        get_target_property(CASVFS_ZSTD_INCLUDES zstd::libzstd_shared
                            INTERFACE_INCLUDE_DIRECTORIES)
    else()
        find_library(ZSTD_LIB NAMES zstd libzstd)
        find_path(ZSTD_INC NAMES zstd.h)
        if(NOT ZSTD_LIB OR NOT ZSTD_INC)
            message(FATAL_ERROR
                "CASVFS_USE_ZSTD=ON (the default) but libzstd was not found. zstd is the "
                "codec current packs are written with, so a client built without it cannot "
                "read them at all. Install zstd (vcpkg install zstd / apt install libzstd-dev / "
                "pacman -S mingw-w64-ucrt-x86_64-zstd) or configure with "
                "-DCASVFS_USE_ZSTD=OFF to build the LZ77-only client.")
        endif()
        list(APPEND CASVFS_EXTRA_LIBS ${ZSTD_LIB})
        include_directories(${ZSTD_INC})
        set(CASVFS_ZSTD_INCLUDES ${ZSTD_INC})
    endif()
    # A zstd from a *foreign* toolchain prefix brings that toolchain's C runtime headers
    # with it. MSVC then takes stdint.h / corecrt.h from that directory instead of its
    # own and dies inside vcruntime.h with "'uintptr_t': undeclared identifier", which
    # reads like a library bug. Fail here instead, where the fix is obvious.
    if(MSVC AND CASVFS_ZSTD_INCLUDES)
        foreach(dir IN LISTS CASVFS_ZSTD_INCLUDES)
            if(EXISTS "${dir}/corecrt.h")
                message(FATAL_ERROR
                    "zstd resolved to ${dir}, a prefix belonging to another C runtime "
                    "(it ships corecrt.h). MSVC cannot mix it with its own headers. "
                    "Use a zstd built for MSVC (e.g. vcpkg install zstd) or point "
                    "-Dzstd_DIR=<prefix>/lib/cmake/zstd at it; without zstd the "
                    "built-in LZ77 codec is used and no option is needed.")
            endif()
        endforeach()
    endif()
    list(APPEND CASVFS_EXTRA_DEFS CASVFS_USE_ZSTD=1)
endif()

# Shared library (.so on Linux/Android, .dll on Windows, .dylib on macOS)
if(CASVFS_BUILD_SHARED AND NOT IOS)
    add_library(casvfs_shared SHARED ${CASVFS_SOURCES})
    set_target_properties(casvfs_shared PROPERTIES OUTPUT_NAME "casvfs")
    # VERSION/SOVERSION make the linker emit DT_SONAME = libcasvfs.so.1 and create symlinks.
    # Android loads the file straight from jniLibs by its exact name, so a versioned soname
    # does not resolve there - keep the plain libcasvfs.so.
    if(NOT ANDROID)
        set_target_properties(casvfs_shared PROPERTIES
            VERSION ${PROJECT_VERSION}
            SOVERSION 1
        )
    endif()
    target_include_directories(casvfs_shared
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:include>
    )
    target_compile_definitions(casvfs_shared PRIVATE CASVFS_EXPORTS ${CASVFS_EXTRA_DEFS})
    target_link_libraries(casvfs_shared PRIVATE ${CASVFS_EXTRA_LIBS})
    # No optimisation flag here: -O2 /O2 hardcoded in the target overrides whatever the
    # build type chose, so a Debug build silently came out optimised and a RelWithDebInfo
    # one lost its choice. CMAKE_CXX_FLAGS_<CONFIG> already carries the right level.
    if(MSVC)
        target_compile_options(casvfs_shared PRIVATE /W4 /utf-8)
    else()
        target_compile_options(casvfs_shared PRIVATE -Wall -Wextra)
    endif()
    if(ANDROID)
        target_link_libraries(casvfs_shared PRIVATE log)
        # Ensure 16KB page-size alignment for Android 15+ devices
        target_link_options(casvfs_shared PRIVATE -Wl,-z,max-page-size=16384)
    endif()
endif()

# Static library (.a on Linux/Android/iOS/macOS, .lib on Windows)
if(CASVFS_BUILD_STATIC)
    add_library(casvfs_static STATIC ${CASVFS_SOURCES})
    if(CASVFS_BUILD_SHARED AND NOT IOS AND NOT WIN32)
        set_target_properties(casvfs_static PROPERTIES OUTPUT_NAME "casvfs")
    elseif(WIN32)
        set_target_properties(casvfs_static PROPERTIES OUTPUT_NAME "casvfs_static")
    else()
        set_target_properties(casvfs_static PROPERTIES OUTPUT_NAME "casvfs")
    endif()
    target_include_directories(casvfs_static
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:include>
    )
    # CASVFS_EXTRA_DEFS must be PUBLIC, not PRIVATE: it carries CASVFS_USE_ZSTD, which decides
    # kHasZstdCodec in types.hpp and which decoder codec.cpp compiles. A consumer that includes
    # that header without the define disagrees with the library it links - the test build here
    # reported "this build has no zstd" while linking a zstd-enabled library.
    target_compile_definitions(casvfs_static PUBLIC CASVFS_STATIC ${CASVFS_EXTRA_DEFS})
    target_link_libraries(casvfs_static PUBLIC ${CASVFS_EXTRA_LIBS})
    if(MSVC)
        target_compile_options(casvfs_static PRIVATE /W4 /utf-8)
    else()
        target_compile_options(casvfs_static PRIVATE -Wall -Wextra)
    endif()
endif()

# CLI Tools (PC / CI)
if(CASVFS_BUILD_TOOLS AND NOT ANDROID AND NOT IOS AND TARGET casvfs_static)
    add_executable(casvfs_ingest tools/casvfs_ingest.cpp)
    target_link_libraries(casvfs_ingest PRIVATE casvfs_static)

    add_executable(casvfs_cli tools/casvfs_cli.cpp)
    target_link_libraries(casvfs_cli PRIVATE casvfs_static)
    if(WIN32)
        # CommandLineToArgvW (tools/utf8_argv.hpp): the tools read the command line as
        # UTF-16 so paths the ANSI code page cannot represent still arrive intact.
        target_link_libraries(casvfs_ingest PRIVATE shell32)
        target_link_libraries(casvfs_cli PRIVATE shell32)
    endif()

    # UnityFS AssetBundle probe / decompressor / uncompressed-rewriter.
    #
    # Split in two so `casvfs_cli pack --ab-rewrite` and the abconv CLI share ONE parser and
    # ONE decode path: abconv_rewrite holds the implementation, abconv is just the front end.
    #
    # enable_language(C) lives here rather than in project(): the vendored codecs are C, but
    # nothing else in the tree is, and a library-only build should not require a C compiler.
    enable_language(C)
    add_library(abconv_rewrite STATIC
        tools/ab_bundle.cpp
        tools/ab_rewrite.cpp
        third_party/abconv/lz4.c
        third_party/abconv/lz4hc.c
        third_party/abconv/LzmaDec.c
    )
    target_include_directories(abconv_rewrite PUBLIC third_party/abconv tools)
    target_compile_definitions(abconv_rewrite PRIVATE LZ4_STATIC_LINKING_ONLY _CRT_SECURE_NO_WARNINGS)
    if(MSVC)
        target_compile_options(abconv_rewrite PRIVATE /W4 /utf-8)
        # lz4.c / LzmaDec.c are third-party C and do not survive /W4 cleanly.
        set_source_files_properties(
            third_party/abconv/lz4.c third_party/abconv/lz4hc.c third_party/abconv/LzmaDec.c
            PROPERTIES COMPILE_OPTIONS "/w")
    else()
        target_compile_options(abconv_rewrite PRIVATE -Wall -Wextra)
        set_source_files_properties(
            third_party/abconv/lz4.c third_party/abconv/lz4hc.c third_party/abconv/LzmaDec.c
            PROPERTIES COMPILE_OPTIONS "-w")
    endif()

    add_executable(abconv tools/abconv.cpp)
    target_link_libraries(abconv PRIVATE abconv_rewrite)
    # casvfs_cli already links casvfs_static; add the rewriter next to it.
    target_link_libraries(casvfs_cli PRIVATE abconv_rewrite)
    if(MSVC)
        target_compile_options(abconv PRIVATE /W4 /utf-8)
        # Same reason as abconv_rewrite above: the front end uses the _wfopen/_wremove pair to
        # reach non-ANSI paths, which MSVC flags as deprecated.
        target_compile_definitions(abconv PRIVATE _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(abconv PRIVATE -Wall -Wextra)
    endif()
    if(WIN32)
        target_link_libraries(abconv PRIVATE shell32)
    endif()
endif()

# Tests
if(CASVFS_BUILD_TESTS AND NOT ANDROID AND NOT IOS AND TARGET casvfs_static)
    enable_testing()
    add_executable(casvfs_tests tests/test_casvfs.cpp)
    target_link_libraries(casvfs_tests PRIVATE casvfs_static)
    add_test(NAME casvfs_unit_and_e2e COMMAND casvfs_tests)
    # The CLI end-to-end cases drive the real binary; without this the suite reports a
    # skip, because the test has no portable way to locate a build artifact on its own.
    if(TARGET casvfs_cli)
        set_tests_properties(casvfs_unit_and_e2e PROPERTIES
            ENVIRONMENT "CASVFS_CLI_BIN=$<TARGET_FILE:casvfs_cli>")
    endif()

    # CLI config/option-table tests (header-only tools/cli_config.hpp).
    add_executable(casvfs_cli_config_tests tests/test_cli_config.cpp)
    target_include_directories(casvfs_cli_config_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tools)
    target_link_libraries(casvfs_cli_config_tests PRIVATE casvfs_static)
    add_test(NAME casvfs_cli_config COMMAND casvfs_cli_config_tests)
    # The fixtures are resolved relative to the source tree.
    set_tests_properties(casvfs_cli_config PROPERTIES
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})

    # Fault-inject POSIX durability syscalls without test hooks in the library.
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(casvfs_durability_tests tests/test_durability.cpp)
        target_link_libraries(casvfs_durability_tests PRIVATE casvfs_static)
        target_link_options(casvfs_durability_tests PRIVATE -Wl,--wrap=fsync -Wl,--wrap=rename)
        add_test(NAME casvfs_posix_durability COMMAND casvfs_durability_tests)
    endif()
endif()

# Install rules
install(DIRECTORY include/casvfs DESTINATION include)
if(TARGET casvfs_shared)
    install(TARGETS casvfs_shared
        RUNTIME DESTINATION bin
        LIBRARY DESTINATION lib
        ARCHIVE DESTINATION lib
    )
endif()
if(TARGET casvfs_static)
    install(TARGETS casvfs_static ARCHIVE DESTINATION lib)
endif()
if(TARGET casvfs_ingest)
    install(TARGETS casvfs_ingest RUNTIME DESTINATION bin)
endif()
if(TARGET casvfs_cli)
    install(TARGETS casvfs_cli RUNTIME DESTINATION bin)
endif()
if(TARGET abconv)
    install(TARGETS abconv RUNTIME DESTINATION bin)
endif()
