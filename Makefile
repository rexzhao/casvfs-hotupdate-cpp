CXX      ?= g++
AR       ?= ar
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -fPIC -fvisibility=hidden -Iinclude
LDFLAGS  ?= -pthread

# The tools read the process command line with GetCommandLineW + CommandLineToArgvW
# (tools/utf8_argv.hpp) so non-ANSI paths survive. MinGW links shell32 by default, but naming
# it keeps that independent of the toolchain's default library list.
ifeq ($(OS),Windows_NT)
LDFLAGS += -lshell32
endif

BUILD_DIR := build/make
LIB_SRCS  := src/crypto.cpp src/fastcdc.cpp src/codec.cpp src/manifest.cpp \
             src/root_manifest.cpp src/subscriptions.cpp src/volume_store.cpp \
             src/vfs.cpp src/ingest.cpp \
             src/casvfs_c.cpp
LIB_OBJS  := $(patsubst src/%.cpp,$(BUILD_DIR)/%.o,$(LIB_SRCS))

SHARED_LIB := $(BUILD_DIR)/libcasvfs.so
STATIC_LIB := $(BUILD_DIR)/libcasvfs.a
INGEST_BIN := $(BUILD_DIR)/casvfs_ingest
CLI_BIN    := $(BUILD_DIR)/casvfs_cli
TEST_BIN   := $(BUILD_DIR)/casvfs_tests
# CLI option-table / config-file tests: includes tools/cli_config.hpp, needs no library.
CLI_TEST_BIN := $(BUILD_DIR)/casvfs_cli_config_tests

# tests/test_durability.cpp links with GNU ld --wrap to fault-inject fsync/rename,
# so it exists only on Linux (CMake gates it the same way).
UNAME_S ?= $(shell uname -s 2>/dev/null)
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

.PHONY: all test clean

all: $(SHARED_LIB) $(STATIC_LIB) $(INGEST_BIN) $(CLI_BIN) $(TEST_BINS)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR) $(NEEDS_BUILD_TMP)

# -MMD -MP: every object records the headers it included, so touching src/*.hpp rebuilds
# whatever needs it. Without this a header edit leaves stale objects behind and the old code
# keeps running - a class that grew a member then has two different sizes, and the result is
# a heap corruption that looks like a logic bug in whatever ran last. It cost three wrong
# diagnoses before it was tracked.
DEPS := $(LIB_OBJS:.o=.d)

$(BUILD_DIR)/%.o: src/%.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -MMD -MP -DCASVFS_EXPORTS -c $< -o $@

-include $(DEPS)

$(SHARED_LIB): $(LIB_OBJS)
	$(CXX) -shared -o $@ $^ $(LDFLAGS)

$(STATIC_LIB): $(LIB_OBJS)
	$(AR) rcs $@ $^

# The tools include their headers from this directory (quoted includes resolve next to
# the source), so track them as prerequisites or a header edit leaves a stale binary.
TOOL_HEADERS := $(wildcard tools/*.hpp)

$(INGEST_BIN): tools/casvfs_ingest.cpp $(TOOL_HEADERS) $(STATIC_LIB)
	$(CXX) $(CXXFLAGS) -MMD -MP -DCASVFS_STATIC $< $(STATIC_LIB) -o $@ $(LDFLAGS)

$(CLI_BIN): tools/casvfs_cli.cpp $(TOOL_HEADERS) $(STATIC_LIB)
	$(CXX) $(CXXFLAGS) -MMD -MP -DCASVFS_STATIC $< $(STATIC_LIB) -o $@ $(LDFLAGS)

$(TEST_BIN): tests/test_casvfs.cpp $(STATIC_LIB)
	$(CXX) $(CXXFLAGS) -MMD -MP -DCASVFS_STATIC $< $(STATIC_LIB) -o $@ $(LDFLAGS)

$(CLI_TEST_BIN): tests/test_cli_config.cpp tools/cli_config.hpp tools/file_list.hpp $(STATIC_LIB)
	$(CXX) $(CXXFLAGS) -MMD -MP -Itools -DCASVFS_STATIC $< $(STATIC_LIB) -o $@ $(LDFLAGS)

ifneq ($(DURABILITY_TEST_BIN),)
$(DURABILITY_TEST_BIN): tests/test_durability.cpp $(STATIC_LIB)
	$(CXX) $(CXXFLAGS) -DCASVFS_STATIC $< $(STATIC_LIB) -o $@ $(LDFLAGS) \
		-Wl,--wrap=fsync -Wl,--wrap=rename
endif

# The CLI end-to-end cases exec the real binary. On Windows that goes through cmd.exe,
# which does not understand an MSYS '/f/work/...' path, so hand it a native one.
CLI_BIN_ABS := $(shell cygpath -w "$(CURDIR)/$(CLI_BIN)" 2>/dev/null || echo "$(CURDIR)/$(CLI_BIN)")

test: $(TEST_BINS) $(CLI_TEST_BIN) $(CLI_BIN)
	CASVFS_CLI_BIN="$(CLI_BIN_ABS)" $(RUN_ENV)./$(TEST_BIN)
	$(RUN_ENV)./$(CLI_TEST_BIN)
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

assert-test:
	@mkdir -p $(BUILD_DIR)/tmp
	$(CXX) $(CXXFLAGS) $(ASSERT_FLAGS) -DCASVFS_STATIC -o $(ASSERT_BIN) \
		$(LIB_SRCS) tests/test_casvfs.cpp $(LDFLAGS)
	CASVFS_CLI_BIN="$(CLI_BIN_ABS)" $(RUN_ENV)./$(ASSERT_BIN)

clean:
	rm -rf $(BUILD_DIR)
