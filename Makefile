CXX      ?= g++
CC       ?= gcc
AR       ?= ar
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -fPIC -fvisibility=hidden -Iinclude
# The vendored UnityFS codecs under third_party/unityfs-codecs are C and are not warning-clean
# at -Wextra.
CFLAGS   ?= -O2 -w -fPIC
LDFLAGS  ?= -pthread

# zstd is a hard dependency: it is the only compressed form the wire has (a chunk that does not
# shrink is stored raw, flags = 0), so a build without it cannot read a single current pack. It is
# detected here rather than in each caller's CXXFLAGS, and a missing one is an error instead of a
# silent fallback to a codec the current pipeline no longer writes.
#
# ZSTD_DIR points at an install prefix; without it the compiler's own include/lib path is used,
# which is where MSYS2 and distro packages put it.
ZSTD_DIR ?=
ZSTD_HEADER := $(firstword $(wildcard $(if $(ZSTD_DIR),$(ZSTD_DIR)/include/)zstd.h \
                                        /c/msys64/ucrt64/include/zstd.h \
                                        /usr/include/zstd.h))
ifeq ($(ZSTD_HEADER),)
$(error zstd.h not found. It is required: install it (apt install libzstd-dev / pacman -S mingw-w64-ucrt-x86_64-zstd) or set ZSTD_DIR=<prefix>)
endif
ZSTD_CPPFLAGS := $(if $(ZSTD_DIR),-I$(ZSTD_DIR)/include)
ZSTD_LDFLAGS  := $(if $(ZSTD_DIR),-L$(ZSTD_DIR)/lib) -lzstd

# The tools read the process command line with GetCommandLineW + CommandLineToArgvW
# (tools/utf8_argv.hpp) so non-ANSI paths survive. MinGW links shell32 by default, but naming
# it keeps that independent of the toolchain's default library list.
ifeq ($(OS),Windows_NT)
LDFLAGS += -lshell32
endif

BUILD_DIR := build/make
# Runtime and offline halves, kept in step with CMakeLists.txt.
#
# The shared library is what clients link, and a player never packs: FastCDC, the ingest pipeline
# and patch_build belong to the static archive only. If these two lists drift apart, `make` and
# `cmake` quietly produce different libcasvfs.so, so both files carry the split.
RUNTIME_SRCS := src/crypto.cpp src/codec.cpp src/manifest.cpp \
                src/patch.cpp src/volume_store.cpp \
                src/vfs.cpp src/casvfs_c.cpp
OFFLINE_SRCS := src/fastcdc.cpp src/ingest.cpp src/patch_build.cpp
LIB_SRCS  := $(RUNTIME_SRCS) $(OFFLINE_SRCS)

RUNTIME_OBJS := $(patsubst src/%.cpp,$(BUILD_DIR)/%.o,$(RUNTIME_SRCS))
OFFLINE_OBJS := $(patsubst src/%.cpp,$(BUILD_DIR)/%.o,$(OFFLINE_SRCS))
LIB_OBJS     := $(RUNTIME_OBJS) $(OFFLINE_OBJS)

SHARED_LIB := $(BUILD_DIR)/libcasvfs.so
STATIC_LIB := $(BUILD_DIR)/libcasvfs.a
CLI_BIN    := $(BUILD_DIR)/casvfs_cli
# Diagnostic, not part of `all`: prints the resident cost of a mount. See tools/measure_memory.cpp.
MEASURE_BIN := $(BUILD_DIR)/casvfs_measure_memory
TEST_BIN   := $(BUILD_DIR)/casvfs_tests

# CLI option-table / config-file tests: includes tools/cli_config.hpp, needs no library.
CLI_TEST_BIN := $(BUILD_DIR)/casvfs_cli_config_tests

# Plugin loader tests. The cases are all on the boundary - a version mismatch, a null vtable
# entry, an open() that fails - so they need real shared libraries to load. Four fixtures are
# built from one source with different defines; the loader is compiled in directly rather than
# reached through the CLI, so a failure names the check instead of an exit code.
PLUGIN_TEST_BIN := $(BUILD_DIR)/casvfs_transform_plugin_tests
DUMMY_SRC       := tests/dummy_transform.cpp
# Recursively expanded: SHLIB_SUFFIX is decided further down, next to the other platform probes.
DUMMY_GOOD      = $(BUILD_DIR)/dummy_transform$(SHLIB_SUFFIX)
DUMMY_MISSING   = $(BUILD_DIR)/dummy_transform_missing$(SHLIB_SUFFIX)
DUMMY_NULL      = $(BUILD_DIR)/dummy_transform_null$(SHLIB_SUFFIX)
DUMMY_BADABI    = $(BUILD_DIR)/dummy_transform_badabi$(SHLIB_SUFFIX)
DUMMY_FAILOPEN  = $(BUILD_DIR)/dummy_transform_failopen$(SHLIB_SUFFIX)
DUMMY_LIBS      = $(DUMMY_GOOD) $(DUMMY_MISSING) $(DUMMY_NULL) $(DUMMY_BADABI) $(DUMMY_FAILOPEN)

# tests/test_durability.cpp links with GNU ld --wrap to fault-inject fsync/rename,
# so it exists only on Linux (CMake gates it the same way).
UNAME_S ?= $(shell uname -s 2>/dev/null)

# Shared-library spelling, used by the plugin loader fixtures. Keyed on uname rather than $(OS)
# because $(OS) is only set when the environment happens to carry it, and a build launched from a
# stripped environment would then quietly produce .so files on Windows.
ifneq (,$(filter MINGW% MSYS% CYGWIN%,$(UNAME_S)))
SHLIB_SUFFIX := .dll
SHLIB_FLAGS  := -shared
else ifeq ($(UNAME_S),Darwin)
SHLIB_SUFFIX := .dylib
SHLIB_FLAGS  := -dynamiclib
else
SHLIB_SUFFIX := .so
SHLIB_FLAGS  := -shared
endif

ifeq ($(UNAME_S),Linux)
DURABILITY_TEST_BIN := $(BUILD_DIR)/casvfs_durability_tests
endif
TEST_BINS := $(TEST_BIN) $(DURABILITY_TEST_BIN)

# MinGW/MSYS g++ is a native Windows binary: it needs TEMP/TMP as a Windows path
# and aborts with "Cannot create temporary file in C:\Windows\: Permission denied"
# when they are unset or POSIX (e.g. /tmp). Build launchers often hand make a
# stripped environment, so normalise TEMP/TMP here and put the scratch directory
# inside the build tree, which is always writable.
ifneq (,$(filter MINGW% MSYS% CYGWIN%,$(UNAME_S)))
BUILD_TMP_WIN := $(shell cygpath -w "$(CURDIR)/$(BUILD_DIR)/tmp" 2>/dev/null)
ifeq (,$(BUILD_TMP_WIN))
BUILD_TMP_WIN := $(shell printf '%s' "$(CURDIR)/$(BUILD_DIR)/tmp" | \
	sed -E 's|^/([A-Za-z])/|\1:/|')
endif
ifeq (,$(shell printf '%s' "$(TEMP)" | grep -Eq '^[A-Za-z]:[\\/]' && echo usable))
TEMP := $(BUILD_TMP_WIN)
TMP  := $(BUILD_TMP_WIN)
export TEMP TMP
NEEDS_BUILD_TMP := $(BUILD_DIR)/tmp
endif
endif

# The test binaries link the compiler's C++ runtime dynamically. If the shell was
# started with a different MSYSTEM than the one the compiler belongs to (e.g.
# MSYSTEM=MINGW64 while g++ lives in ucrt64), the loader picks up the wrong
# libstdc++ and every run dies with exit code 127 before printing anything. Prepend
# the compiler's own directory for the run, which is where its DLLs are.
CXX_BINDIR := $(patsubst %/,%,$(dir $(shell command -v $(CXX) 2>/dev/null)))
RUN_ENV = $(if $(CXX_BINDIR),PATH="$(CXX_BINDIR):$$PATH" ,)

.PHONY: all test clean measure

all: $(SHARED_LIB) $(STATIC_LIB) $(CLI_BIN) $(TEST_BINS)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR) $(NEEDS_BUILD_TMP)

# -MMD -MP: every object records the headers it included, so touching src/*.hpp rebuilds
# whatever needs it. Without this a header edit leaves stale objects behind and the old code
# keeps running - a class that grew a member then has two different sizes, and the result is
# a heap corruption that looks like a logic bug in whatever ran last. It cost three wrong
# diagnoses before it was tracked.
DEPS := $(LIB_OBJS:.o=.d)

# -MMD tracks headers, not command lines: pointing ZSTD_DIR somewhere else leaves every object "up
# to date" while the binary keeps the previous headers and library. A stamp file with the current
# flags invalidates the objects whenever that prefix changes.
# Kept next to build/ rather than inside it: $(file ...) is evaluated while the makefile is
# parsed, which is before $(BUILD_DIR) is created (and after `make clean` removed it).
CODEFLAGS_STAMP := $(BUILD_DIR)/.codecflags
CODEFLAGS_CURRENT := $(ZSTD_CPPFLAGS) $(ZSTD_LDFLAGS)
CODEFLAGS_PREVIOUS := $(shell cat $(CODEFLAGS_STAMP) 2>/dev/null)
ifneq ($(CODEFLAGS_PREVIOUS),$(CODEFLAGS_CURRENT))
# A timestamp is not enough: make compares mtimes, and the stamp gets rewritten during the same
# run that already decided the objects were current. Deleting them is what actually makes a codec
# switch take effect. Done at parse time so it happens before dependency resolution.
$(shell rm -f $(LIB_OBJS) 2>/dev/null; mkdir -p $(BUILD_DIR) $(NEEDS_BUILD_TMP) && printf '%s' '$(CODEFLAGS_CURRENT)' > $(CODEFLAGS_STAMP))
endif

$(LIB_OBJS): | $(BUILD_DIR)


$(BUILD_DIR)/%.o: src/%.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(ZSTD_CPPFLAGS) -MMD -MP -DCASVFS_EXPORTS -c $< -o $@

-include $(DEPS)

$(SHARED_LIB): $(RUNTIME_OBJS)
	$(CXX) -shared -o $@ $^ $(LDFLAGS) $(ZSTD_LDFLAGS)

$(STATIC_LIB): $(LIB_OBJS)
	$(AR) rcs $@ $^

# The tools include their headers from this directory (quoted includes resolve next to
# the source), so track them as prerequisites or a header edit leaves a stale binary.
TOOL_HEADERS := $(wildcard tools/*.hpp)
# The content transform is a plugin loaded at run time from next to this binary
# (include/casvfs/casvfs_transform.h), so the CLI links the loader and nothing else.
$(CLI_BIN): tools/casvfs_cli.cpp tools/transform_plugin.cpp $(TOOL_HEADERS) $(STATIC_LIB)
	$(CXX) $(CXXFLAGS) $(ZSTD_CPPFLAGS) -MMD -MP -DCASVFS_STATIC -Itools \
		tools/casvfs_cli.cpp tools/transform_plugin.cpp $(STATIC_LIB) -o $@ $(LDFLAGS) $(ZSTD_LDFLAGS)

$(MEASURE_BIN): tools/measure_memory.cpp $(STATIC_LIB)
	$(CXX) $(CXXFLAGS) $(ZSTD_CPPFLAGS) -MMD -MP -DCASVFS_STATIC $< $(STATIC_LIB) \
		-o $@ $(LDFLAGS) $(ZSTD_LDFLAGS)

$(TEST_BIN): tests/test_casvfs.cpp $(STATIC_LIB)
	$(CXX) $(CXXFLAGS) $(ZSTD_CPPFLAGS) -MMD -MP -DCASVFS_STATIC $< $(STATIC_LIB) \
		-o $@ $(LDFLAGS) $(ZSTD_LDFLAGS)

$(CLI_TEST_BIN): tests/test_cli_config.cpp tools/cli_config.hpp tools/file_list.hpp $(STATIC_LIB)
	$(CXX) $(CXXFLAGS) $(ZSTD_CPPFLAGS) -MMD -MP -Itools -DCASVFS_STATIC $< $(STATIC_LIB) \
		-o $@ $(LDFLAGS) $(ZSTD_LDFLAGS)

$(DUMMY_GOOD): $(DUMMY_SRC)
	$(CXX) $(CXXFLAGS) $(SHLIB_FLAGS) -Iinclude -DCASVFS_TRANSFORM_BUILD $< -o $@ $(LDFLAGS)
$(DUMMY_MISSING): $(DUMMY_SRC)
	$(CXX) $(CXXFLAGS) $(SHLIB_FLAGS) -Iinclude -DCASVFS_TRANSFORM_BUILD -DDUMMY_MISSING_SYMBOL $< -o $@ $(LDFLAGS)
$(DUMMY_NULL): $(DUMMY_SRC)
	$(CXX) $(CXXFLAGS) $(SHLIB_FLAGS) -Iinclude -DCASVFS_TRANSFORM_BUILD -DDUMMY_NULL_POINTER $< -o $@ $(LDFLAGS)
$(DUMMY_BADABI): $(DUMMY_SRC)
	$(CXX) $(CXXFLAGS) $(SHLIB_FLAGS) -Iinclude -DCASVFS_TRANSFORM_BUILD -DDUMMY_BAD_ABI $< -o $@ $(LDFLAGS)
$(DUMMY_FAILOPEN): $(DUMMY_SRC)
	$(CXX) $(CXXFLAGS) $(SHLIB_FLAGS) -Iinclude -DCASVFS_TRANSFORM_BUILD -DDUMMY_ALWAYS_FAIL_OPEN $< -o $@ $(LDFLAGS)

$(PLUGIN_TEST_BIN): tests/test_transform_plugin.cpp tools/transform_plugin.cpp \
                    tools/transform_plugin.hpp include/casvfs/casvfs_transform.h
	$(CXX) $(CXXFLAGS) -MMD -MP -Iinclude -Itools $< tools/transform_plugin.cpp \
		-o $@ $(LDFLAGS)

ifneq ($(DURABILITY_TEST_BIN),)
$(DURABILITY_TEST_BIN): tests/test_durability.cpp $(STATIC_LIB)
	# Links the zstd-enabled libcasvfs.a, so the zstd flags are part of this rule too.
	$(CXX) $(CXXFLAGS) $(ZSTD_CPPFLAGS) -DCASVFS_STATIC $< $(STATIC_LIB) -o $@ $(LDFLAGS) \
		$(ZSTD_LDFLAGS) -Wl,--wrap=fsync -Wl,--wrap=rename
endif

# The CLI end-to-end cases exec the real binary. On Windows that goes through cmd.exe,
# which does not understand an MSYS '/f/work/...' path, so hand it a native one.
#
# The .exe has to be appended here rather than left to cygpath: cygpath only adds it when the file
# already exists, so on a clean tree - where CLI_BIN has not been built yet at parse time - it
# would hand back a name that cli_bin() cannot stat, and the three CLI end-to-end cases would
# print [SKIP] and pass without running a single command.
#
# Detected from uname rather than $(OS): make does not inherit that variable here, so an OS check
# would silently evaluate to the non-Windows branch.
ifneq (, $(filter MINGW% MSYS% CYGWIN%, $(shell uname -s 2>/dev/null)))
CLI_EXE := .exe
else
CLI_EXE :=
endif
CLI_BIN_ABS := $(shell cygpath -w "$(CURDIR)/$(CLI_BIN)$(CLI_EXE)" 2>/dev/null || echo "$(CURDIR)/$(CLI_BIN)$(CLI_EXE)")

test: $(TEST_BINS) $(CLI_TEST_BIN) $(CLI_BIN) $(PLUGIN_TEST_BIN) $(DUMMY_LIBS)
	CASVFS_CLI_BIN="$(CLI_BIN_ABS)" $(RUN_ENV)./$(TEST_BIN)
	$(RUN_ENV)./$(CLI_TEST_BIN)
	$(RUN_ENV)./$(PLUGIN_TEST_BIN) $(DUMMY_GOOD) $(DUMMY_MISSING) $(DUMMY_NULL) $(DUMMY_BADABI) \
		$(DUMMY_FAILOPEN)
ifneq ($(DURABILITY_TEST_BIN),)
	$(RUN_ENV)./$(DURABILITY_TEST_BIN)
endif

# The suite again, with libstdc++'s container assertions on. `operator[]` and `front()` on
# an out-of-range index then abort with the offending container instead of reading garbage,
# which is how a test that builds its fixture wrong gets caught on a platform without ASan
# (MSYS2 UCRT ships no libasan). Opt-in: it needs a separate compile of every source, so it
# roughly doubles a from-scratch test build.
ASSERT_BIN := $(BUILD_DIR)/casvfs_tests_assertions
ASSERT_FLAGS := -O1 -g -D_GLIBCXX_ASSERTIONS

# Builds the memory diagnostic. Kept out of `all` and out of `test`: it prints numbers rather than
# asserting them, so a regression has to be read by a person.
measure: $(MEASURE_BIN)
	@echo "built $(MEASURE_BIN)"
	@echo "run: ./$(MEASURE_BIN) <store-dir> <manifest> <key-id:64hex>"

assert-test:
	@mkdir -p $(BUILD_DIR)/tmp
	$(CXX) $(CXXFLAGS) $(ASSERT_FLAGS) $(ZSTD_CPPFLAGS) -DCASVFS_STATIC -o $(ASSERT_BIN) \
		$(LIB_SRCS) tests/test_casvfs.cpp $(LDFLAGS) $(ZSTD_LDFLAGS)
	CASVFS_CLI_BIN="$(CLI_BIN_ABS)" $(RUN_ENV)./$(ASSERT_BIN)

clean:
	@rm -f $(CODEFLAGS_STAMP)
	rm -rf $(BUILD_DIR)
