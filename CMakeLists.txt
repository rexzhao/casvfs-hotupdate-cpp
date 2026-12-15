cmake_minimum_required(VERSION 3.16)
project(casvfs VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# The vendored zstd and cJSON are C. Hidden visibility keeps their symbols out of the shared
# library's export table, which is what lets check_export_table prove nothing leaked.
set(CMAKE_C_VISIBILITY_PRESET hidden)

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
    # Sealing and compression call zstd's encoder; the client links only the decoder half, so
    # these live here or casvfs_shared fails to link.
    src/codec_encode.cpp
    src/manifest_seal.cpp
)

set(CASVFS_SOURCES ${CASVFS_RUNTIME_SOURCES} ${CASVFS_OFFLINE_SOURCES})

find_package(Threads REQUIRED)

set(CASVFS_EXTRA_LIBS Threads::Threads)
set(CASVFS_EXTRA_DEFS "")

# zstd is a hard dependency: it is the only compressed form the wire has (a chunk that does not
# shrink is stored raw), so a build without it cannot read a current pack at all. There is no
# "no compression" fallback - the previous CASVFS_USE_ZSTD=OFF produced a binary that looked fine
# and failed on every release.
#
# It is bundled, not required from the host: third_party/zstd holds the official single-file
# amalgamations at v1.5.7. The client runtime links zstddeclib.c (decompressor only) and the
# offline half links zstd.c (full), so a shipped .so/.dll contains no encoder it could call. Set
# CASVFS_USE_SYSTEM_ZSTD=ON to link the platform package instead.
option(CASVFS_USE_SYSTEM_ZSTD "Link system libzstd instead of the bundled single-file zstd" OFF)

set(CASVFS_ZSTD_DEFS
    ZSTD_DISABLE_ASM=1          # the bundled asm paths are fragile on ARMv7 and buy nothing here
    ZSTD_LEGACY_SUPPORT=0       # no pre-0.8 frames exist on any content line this packer produces
    ZSTDLIB_VISIBILITY=         # empty: no ZSTD_* symbol enters the export table
    ZSTDLIB_STATIC_API=
    ZSTDERRORLIB_VISIBILITY=
)

if(CASVFS_USE_SYSTEM_ZSTD)
    find_package(zstd QUIET)
    if(TARGET zstd::libzstd_static)
        list(APPEND CASVFS_EXTRA_LIBS zstd::libzstd_static)
        get_target_property(CASVFS_ZSTD_INCLUDES zstd::libzstd_static INTERFACE_INCLUDE_DIRECTORIES)
    elseif(TARGET zstd::libzstd_shared)
        list(APPEND CASVFS_EXTRA_LIBS zstd::libzstd_shared)
        get_target_property(CASVFS_ZSTD_INCLUDES zstd::libzstd_shared INTERFACE_INCLUDE_DIRECTORIES)
    else()
        find_library(ZSTD_LIB NAMES zstd libzstd)
        find_path(ZSTD_INC NAMES zstd.h)
        if(NOT ZSTD_LIB OR NOT ZSTD_INC)
            message(FATAL_ERROR
                "CASVFS_USE_SYSTEM_ZSTD=ON but libzstd was not found. Install it "
                "(apt install libzstd-dev / pacman -S mingw-w64-ucrt-x86_64-zstd) or point "
                "-Dzstd_DIR at a prefix. Without the option the bundled copy is used and nothing "
                "has to be installed.")
        endif()
        # Link by name, not by the absolute path find_library just returned: casvfs_static exports
        # its link dependencies PUBLIC, so that path would be written into casvfsTargets.cmake and
        # the installed package would resolve zstd only on the machine that built it. The bare name
        # goes through the normal library search path - which is where a distro's libzstd lives,
        # and the reason this fallback exists at all.
        list(APPEND CASVFS_EXTRA_LIBS zstd)
        set(CASVFS_ZSTD_INCLUDES ${ZSTD_INC})
        # The bare name only resolves if its directory is searched, and a zstd in a prefix the
        # compiler does not look at by default would otherwise fail to link this build itself.
        # PRIVATE on purpose: a link directory added to the export would reintroduce exactly the
        # machine-specific path the paragraph above avoids.
        get_filename_component(CASVFS_ZSTD_LIB_DIR "${ZSTD_LIB}" DIRECTORY)
        set(CASVFS_ZSTD_LINK_DIRS ${CASVFS_ZSTD_LIB_DIR})
    endif()
    # A zstd from a foreign toolchain prefix brings that toolchain's C runtime headers with it.
    # MSVC then takes stdint.h / corecrt.h from there and dies inside vcruntime.h with
    # "'uintptr_t': undeclared identifier", which reads like a library bug. Fail here instead.
    if(MSVC AND CASVFS_ZSTD_INCLUDES)
        foreach(dir IN LISTS CASVFS_ZSTD_INCLUDES)
            if(EXISTS "${dir}/corecrt.h")
                message(FATAL_ERROR
                    "zstd resolved to ${dir}, a prefix belonging to another C runtime. MSVC cannot "
                    "mix it with its own headers. Use a zstd built for MSVC, or leave "
                    "CASVFS_USE_SYSTEM_ZSTD off and use the bundled copy.")
            endif()
        endforeach()
    endif()
else()
    set(CASVFS_ZSTD_INCLUDES "${CMAKE_CURRENT_SOURCE_DIR}/third_party/zstd")

    # Compiled straight into whichever target needs it. Per-source properties carry the options
    # that an OBJECT library would have carried, without creating a target that cannot be
    # installed and therefore cannot be referenced by an exported one.
    set(CASVFS_ZSTD_DEC_SRC third_party/zstd/zstddeclib.c)
    set(CASVFS_ZSTD_FULL_SRC third_party/zstd/zstd.c)
    set_source_files_properties(${CASVFS_ZSTD_DEC_SRC} ${CASVFS_ZSTD_FULL_SRC} PROPERTIES
        INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/third_party/zstd"
        COMPILE_DEFINITIONS "${CASVFS_ZSTD_DEFS}"
        # Vendored C is not written to this project's warning standard and is not held to it.
        # -fvisibility=hidden is load-bearing: ELF exports every symbol by default and
        # ZSTDLIB_VISIBILITY= stops zstd declaring its own, so without it the .so leaks the whole
        # ZSTD_* API. Windows needs nothing here (a PE DLL exports only what it is asked to).
        COMPILE_OPTIONS "$<$<CXX_COMPILER_ID:MSVC>:/W0>$<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-w;-fvisibility=hidden>")
endif()

# cJSON reads release indexes, which only the offline half does. A game client parses them with
# whatever its platform already ships, so this never reaches casvfs_shared.
set(CASVFS_CJSON_SRC third_party/cjson/cJSON.c)
set(CASVFS_JSON_INCLUDES "${CMAKE_CURRENT_SOURCE_DIR}/third_party/cjson")
set_source_files_properties(${CASVFS_CJSON_SRC} PROPERTIES
    INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/third_party/cjson"
    COMPILE_OPTIONS "$<$<CXX_COMPILER_ID:MSVC>:/W0>$<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-w>")

# Every target that compiles this project's sources reaches into third_party/: codec*.cpp include
# <zstd.h>, and tools/casvfs_cli.cpp includes ../src/ingest_json.hpp which includes <cJSON.h>.
# A directory-level include keeps that in one place instead of repeating it per target.
include_directories(${CASVFS_ZSTD_INCLUDES} ${CASVFS_JSON_INCLUDES})

# Shared library (.so on Linux/Android, .dll on Windows, .dylib on macOS)
if(CASVFS_BUILD_SHARED AND NOT IOS)
    # Runtime sources only. The offline half (run_ingest, build_patch_between, FastCDC) is not
    # linked in: a game client never packs, and shipping the packer in the .so/.dll would carry
    # the chunker plus the whole ingest pipeline on every phone. Anything that needs both links
    # casvfs_static instead.
    # $<TARGET_OBJECTS:> rather than target_link_libraries: folding the objects in keeps the
    # export set free of a target that is never installed (an OBJECT library cannot be), and it
    # makes the encoder's absence a link error rather than a convention.
    if(CASVFS_USE_SYSTEM_ZSTD)
        add_library(casvfs_shared SHARED ${CASVFS_RUNTIME_SOURCES})
    else()
        # Decompressor half only. If a runtime source ever calls ZSTD_compress*, this link fails -
        # which is the point: "the shipped library contains no encoder" stops being a promise.
        add_library(casvfs_shared SHARED ${CASVFS_RUNTIME_SOURCES} ${CASVFS_ZSTD_DEC_SRC})
    endif()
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
        PRIVATE
            # Bundled zstd.h. cJSON is not here: no runtime source parses JSON.
            ${CASVFS_ZSTD_INCLUDES}
    )
    target_compile_definitions(casvfs_shared PRIVATE CASVFS_EXPORTS ${CASVFS_EXTRA_DEFS})
    if(CASVFS_ZSTD_LINK_DIRS)
        target_link_directories(casvfs_shared PRIVATE ${CASVFS_ZSTD_LINK_DIRS})
    endif()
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
    if(CASVFS_USE_SYSTEM_ZSTD)
        add_library(casvfs_static STATIC ${CASVFS_SOURCES} ${CASVFS_CJSON_SRC})
    else()
        add_library(casvfs_static STATIC ${CASVFS_SOURCES}
            ${CASVFS_ZSTD_FULL_SRC} ${CASVFS_CJSON_SRC})
    endif()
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
        PRIVATE
            ${CASVFS_ZSTD_INCLUDES}
            ${CASVFS_JSON_INCLUDES}
    )
    # CASVFS_EXTRA_DEFS is PUBLIC, not PRIVATE: a consumer that compiles a header without the
    # flags it was built with disagrees with the library it links.
    target_compile_definitions(casvfs_static PUBLIC CASVFS_STATIC ${CASVFS_EXTRA_DEFS})
    if(CASVFS_ZSTD_LINK_DIRS)
        target_link_directories(casvfs_static PRIVATE ${CASVFS_ZSTD_LINK_DIRS})
    endif()
    target_link_libraries(casvfs_static PUBLIC ${CASVFS_EXTRA_LIBS})
    # PRIVATE: CMake folds an OBJECT library's objects into this archive, so a consumer of
    # libcasvfs.a already has zstd and cJSON inside it and needs nothing else. PUBLIC would put
    # those object libraries into the export set and make find_package demand them.
    if(TARGET casvfs_zstd_declib_full)
        target_link_libraries(casvfs_static PRIVATE casvfs_zstd_declib_full)
    endif()
    if(TARGET casvfs_cjson)
        target_link_libraries(casvfs_static PRIVATE casvfs_cjson)
    endif()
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
# Two vendored components now, and only the zstd one is linked into the client library; cJSON is
# offline-only but still ships source in this tree.
install(FILES third_party/zstd/LICENSE
    DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/casvfs
    RENAME third-party-zstd.txt
)
install(FILES third_party/cjson/LICENSE
    DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/casvfs
    RENAME third-party-cjson.txt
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

    # Written into the installed casvfsConfig.cmake as one line, or a comment when there is nothing
    # to resolve. Only a package built with CASVFS_USE_SYSTEM_ZSTD=ON leaves zstd to the consumer;
    # the default build compiles it in and must stay installable with nothing else present.
    if(CASVFS_USE_SYSTEM_ZSTD)
        set(CASVFS_ZSTD_CONFIG_DEPENDENCY
"# This package was built with CASVFS_USE_SYSTEM_ZSTD=ON, so libzstd is a dependency of the
# consumer and has to be present, not merely look present.
#
# The export may name zstd::libzstd_static / zstd::libzstd_shared, in which case the imported
# target has to exist before casvfsTargets.cmake is included - otherwise CMake fails inside that
# file with an error about an undefined target, which points at the wrong place. When the export
# instead names the bare library, the linker resolves it through its normal search paths.
if(NOT TARGET zstd::libzstd_static AND NOT TARGET zstd::libzstd_shared)
    find_package(zstd QUIET)
endif()
if(NOT TARGET zstd::libzstd_static AND NOT TARGET zstd::libzstd_shared)
    find_library(CASVFS_ZSTD_LIBRARY NAMES zstd libzstd)
    if(NOT CASVFS_ZSTD_LIBRARY)
        set(casvfs_FOUND FALSE)
        set(casvfs_NOT_FOUND_MESSAGE
            \"casvfs was built with CASVFS_USE_SYSTEM_ZSTD=ON and needs libzstd, which was not found. Install it, or use a build of casvfs that bundles zstd.\")
        return()
    endif()
    # The export was written by a build that found zstd through its CMake package, so
    # casvfsTargets.cmake names zstd::libzstd_static or zstd::libzstd_shared directly. A consumer
    # with only the library and no package would then fail on an undefined imported target, and the
    # error appears inside casvfsTargets.cmake rather than here. Stand the names up from the library
    # that was actually found, so the export resolves either way.
    if(NOT TARGET zstd::libzstd_static)
        add_library(zstd::libzstd_static UNKNOWN IMPORTED)
        set_target_properties(zstd::libzstd_static PROPERTIES
            IMPORTED_LOCATION \"\${CASVFS_ZSTD_LIBRARY}\")
    endif()
    if(NOT TARGET zstd::libzstd_shared)
        add_library(zstd::libzstd_shared UNKNOWN IMPORTED)
        set_target_properties(zstd::libzstd_shared PROPERTIES
            IMPORTED_LOCATION \"\${CASVFS_ZSTD_LIBRARY}\")
    endif()
    unset(CASVFS_ZSTD_LIBRARY)
endif()")
    else()
        set(CASVFS_ZSTD_CONFIG_DEPENDENCY
"# zstd is compiled into this package from the bundled amalgamation: no external dependency.")
    endif()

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
