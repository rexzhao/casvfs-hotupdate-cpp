cmake_minimum_required(VERSION 3.16)
project(casvfs VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Build options
option(CASVFS_BUILD_SHARED "Build shared library (.so / .dll / .dylib)" ON)
option(CASVFS_BUILD_STATIC "Build static library (.a / .lib)" ON)
option(CASVFS_BUILD_TOOLS  "Build the offline casvfs_cli tool" ON)
option(CASVFS_BUILD_TESTS  "Build unit and end-to-end tests" ON)
# zstd is the wire default: the packer writes zstd chunks and zstd sub-manifest images, and a
# reader without it cannot even open an envelope. So it is ON unless asked off - the old OFF
# default produced clients that failed on every current pack with a message about shard
# manifests. Turning it off still builds: those clients write and read LZ77 only, which is what
# a platform with no zstd available (and no packs from this pipeline) would want.

# Hide internal symbols by default on POSIX/Android/iOS/macOS so only CASVFS_API C ABI is exported
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# Everything a client needs at runtime: read chunks, open manifests and patches, mount, collect.
#
# This is what the shared library is built from, so it is deliberately narrow - a player links it
# on Android and iOS, where every megabyte and every exported symbol costs. Nothing here packs.
set(CASVFS_RUNTIME_SOURCES
    src/crypto.cpp
    src/codec.cpp
    src/manifest.cpp
    src/patch.cpp
    src/volume_store.cpp
    src/vfs.cpp
    src/casvfs_c.cpp
)

# Offline authoring: chunking a tree into a release, and deriving a patch between two of them.
# Only the CLI, the tests and the static library need these; FASTCDC is the chunker, and
# ingest.cpp is the packer that drives it.
set(CASVFS_OFFLINE_SOURCES
    src/fastcdc.cpp
    src/ingest.cpp
    src/patch_build.cpp
)

set(CASVFS_SOURCES ${CASVFS_RUNTIME_SOURCES} ${CASVFS_OFFLINE_SOURCES})

find_package(Threads REQUIRED)

set(CASVFS_EXTRA_LIBS Threads::Threads)
set(CASVFS_EXTRA_DEFS "")

# zstd is a hard dependency: it is the only compressed form the wire has (a chunk that does not
# shrink is stored raw), so a build without it cannot read a current pack at all. No option, no
# fallback - the previous "-DCASVFS_USE_ZSTD=OFF" produced a binary that looked fine and failed on
# every release.
#
# A zstd built for MSVC ships in third_party/msvc-zstd (v1.5.7, static, x64). Prefer it when
# building with MSVC: MSYS2/distro zstd is built against another C runtime and MSVC cannot include
# its headers (the corecrt.h check below exists precisely for that), which would otherwise need
# -Dzstd_DIR by hand on every Windows machine.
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
                "libzstd was not found, and it is required: it is the only compressed codec the "
                "format has, so a build without it cannot read a current pack at all. Install it "
                "(vcpkg install zstd / apt install libzstd-dev / "
                "pacman -S mingw-w64-ucrt-x86_64-zstd) or point -Dzstd_DIR at a prefix.")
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
                    "-Dzstd_DIR=<prefix>/lib/cmake/zstd at it.")
            endif()
        endforeach()
    endif()

# Shared library (.so on Linux/Android, .dll on Windows, .dylib on macOS)
if(CASVFS_BUILD_SHARED AND NOT IOS)
    # Runtime sources only. The offline half (run_ingest, build_patch_between, FastCDC) is not
    # linked in: a game client never packs, and shipping the packer in the .so/.dll would carry
    # the chunker plus the whole ingest pipeline on every phone. Anything that needs both links
    # casvfs_static instead.
    add_library(casvfs_shared SHARED ${CASVFS_RUNTIME_SOURCES})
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
    # CASVFS_EXTRA_DEFS is PUBLIC, not PRIVATE: a consumer that compiles a header without the
    # flags it was built with disagrees with the library it links.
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
    # The content transform (decrypt / decompress before chunking) is NOT linked in. It is a
    # plugin loaded at run time from next to this executable; see
    # include/casvfs/casvfs_transform.h. Absent plugin, bytes are packed as they sit on disk.
    add_executable(casvfs_cli
        tools/casvfs_cli.cpp
        tools/transform_plugin.cpp
    )
    target_link_libraries(casvfs_cli PRIVATE casvfs_static)
    if(WIN32)
        # CommandLineToArgvW (tools/utf8_argv.hpp): the tools read the command line as
        # UTF-16 so paths the ANSI code page cannot represent still arrive intact.
        target_link_libraries(casvfs_cli PRIVATE shell32)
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

    # Plugin loader tests. Every case is on the binary boundary - a version mismatch, a null vtable
    # entry, an open() that fails before options exist - so five fixtures are built from one source
    # with different defines and passed to the test as arguments.
    add_executable(casvfs_transform_plugin_tests tests/test_transform_plugin.cpp
                                                  tools/transform_plugin.cpp)
    target_include_directories(casvfs_transform_plugin_tests PRIVATE
                               ${CMAKE_CURRENT_SOURCE_DIR}/tools
                               ${CMAKE_CURRENT_SOURCE_DIR}/include)
    if(WIN32)
        target_link_libraries(casvfs_transform_plugin_tests PRIVATE shell32)
    endif()

    set(DUMMY_SRC ${CMAKE_CURRENT_SOURCE_DIR}/tests/dummy_transform.cpp)
    set(DUMMY_FIXTURES "")
    foreach(variant good missing null badabi failopen)
        set(defs "")
        if(variant STREQUAL "missing")
            set(defs DUMMY_MISSING_SYMBOL)
        elseif(variant STREQUAL "null")
            set(defs DUMMY_NULL_POINTER)
        elseif(variant STREQUAL "badabi")
            set(defs DUMMY_BAD_ABI)
        elseif(variant STREQUAL "failopen")
            set(defs DUMMY_ALWAYS_FAIL_OPEN)
        endif()
        add_library(dummy_transform_${variant} MODULE ${DUMMY_SRC})
        target_include_directories(dummy_transform_${variant} PRIVATE
                                   ${CMAKE_CURRENT_SOURCE_DIR}/include)
        # CASVFS_TRANSFORM_API expands to __declspec(dllexport) only when this is set; without it
        # the fixtures build on MSVC but export nothing, and every case degenerates into
        # "missing export".
        target_compile_definitions(dummy_transform_${variant} PRIVATE CASVFS_TRANSFORM_BUILD)
        if(defs)
            target_compile_definitions(dummy_transform_${variant} PRIVATE ${defs})
        endif()
        # MODULE libraries are not given the right suffix by default on some generators; the test
        # is told the exact file name so it never has to guess.
        set_target_properties(dummy_transform_${variant} PROPERTIES PREFIX "")
        list(APPEND DUMMY_FIXTURES $<TARGET_FILE:dummy_transform_${variant}>)
    endforeach()
    add_dependencies(casvfs_transform_plugin_tests
                     dummy_transform_good dummy_transform_missing dummy_transform_null
                     dummy_transform_badabi dummy_transform_failopen)
    add_test(NAME casvfs_transform_plugin COMMAND casvfs_transform_plugin_tests
             ${DUMMY_FIXTURES})

    # Fault-inject POSIX durability syscalls without test hooks in the library.
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_executable(casvfs_durability_tests tests/test_durability.cpp)
        target_link_libraries(casvfs_durability_tests PRIVATE casvfs_static)
        target_link_options(casvfs_durability_tests PRIVATE -Wl,--wrap=fsync -Wl,--wrap=rename)
        add_test(NAME casvfs_posix_durability COMMAND casvfs_durability_tests)
    endif()
endif()

# Namespaced aliases: add_subdirectory()/FetchContent consumers link casvfs::shared or
# casvfs::static without having to know which of the two the project actually built, and the same
# names work after find_package() because the export set carries them.
if(TARGET casvfs_shared AND NOT TARGET casvfs::shared)
    add_library(casvfs::shared ALIAS casvfs_shared)
endif()
if(TARGET casvfs_static AND NOT TARGET casvfs::static)
    add_library(casvfs::static ALIAS casvfs_static)
endif()

# Install rules
include(GNUInstallDirs)
install(DIRECTORY include/casvfs DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

# Third-party licences travel with the binaries they are compiled into. The bundled MSVC zstd is a
# static library, so a casvfs.dll built here contains zstd code and its BSD notice has to be
# reproduced in the distribution - zstd.h carries the attribution for source consumers, but a
# shipped DLL has no headers next to it. Deliberately not the project's own LICENSE: this says what
# someone else's code requires, nothing about the terms this library is offered under.
install(FILES third_party/msvc-zstd/LICENSE
    DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/casvfs
    RENAME third-party-zstd.txt
    OPTIONAL
)

set(_casvfs_exported_targets)
if(TARGET casvfs_shared)
    install(TARGETS casvfs_shared
        EXPORT casvfsTargets
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    )
    list(APPEND _casvfs_exported_targets casvfs_shared)
endif()
if(TARGET casvfs_static)
    install(TARGETS casvfs_static
        EXPORT casvfsTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    )
    list(APPEND _casvfs_exported_targets casvfs_static)
endif()
if(TARGET casvfs_cli)
    install(TARGETS casvfs_cli RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
endif()

# find_package(casvfs) support: export the targets and generate a config file that re-creates the
# namespaced aliases for installed consumers (an ALIAS is not exported; the namespace is).
if(_casvfs_exported_targets)
    install(EXPORT casvfsTargets
        FILE casvfsTargets.cmake
        NAMESPACE casvfs::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/casvfs
    )

    include(CMakePackageConfigHelpers)
    configure_package_config_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/cmake/casvfsConfig.cmake.in
        ${CMAKE_CURRENT_BINARY_DIR}/casvfsConfig.cmake
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/casvfs
    )
    write_basic_package_version_file(
        ${CMAKE_CURRENT_BINARY_DIR}/casvfsConfigVersion.cmake
        VERSION ${PROJECT_VERSION}
        COMPATIBILITY SameMajorVersion
    )
    install(FILES
        ${CMAKE_CURRENT_BINARY_DIR}/casvfsConfig.cmake
        ${CMAKE_CURRENT_BINARY_DIR}/casvfsConfigVersion.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/casvfs
    )
endif()
