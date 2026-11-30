CXX      ?= g++
AR       ?= ar
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -fPIC -fvisibility=hidden -Iinclude
LDFLAGS  ?= -pthread

BUILD_DIR := build/make
LIB_SRCS  := src/crypto.cpp src/fastcdc.cpp src/codec.cpp src/manifest.cpp \
             src/volume_store.cpp src/vfs.cpp src/ingest.cpp src/casvfs_c.cpp
LIB_OBJS  := $(patsubst src/%.cpp,$(BUILD_DIR)/%.o,$(LIB_SRCS))

SHARED_LIB := $(BUILD_DIR)/libcasvfs.so
STATIC_LIB := $(BUILD_DIR)/libcasvfs.a
INGEST_BIN := $(BUILD_DIR)/casvfs_ingest
CLI_BIN    := $(BUILD_DIR)/casvfs_cli
TEST_BIN   := $(BUILD_DIR)/casvfs_tests

.PHONY: all test clean

all: $(SHARED_LIB) $(STATIC_LIB) $(INGEST_BIN) $(CLI_BIN) $(TEST_BIN)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: src/%.cpp | $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -DCASVFS_EXPORTS -c $< -o $@

$(SHARED_LIB): $(LIB_OBJS)
	$(CXX) -shared -o $@ $^ $(LDFLAGS)

$(STATIC_LIB): $(LIB_OBJS)
	$(AR) rcs $@ $^

$(INGEST_BIN): tools/casvfs_ingest.cpp $(STATIC_LIB)
	$(CXX) $(CXXFLAGS) -DCASVFS_STATIC $< $(STATIC_LIB) -o $@ $(LDFLAGS)

$(CLI_BIN): tools/casvfs_cli.cpp $(STATIC_LIB)
	$(CXX) $(CXXFLAGS) -DCASVFS_STATIC $< $(STATIC_LIB) -o $@ $(LDFLAGS)

$(TEST_BIN): tests/test_casvfs.cpp $(STATIC_LIB)
	$(CXX) $(CXXFLAGS) -DCASVFS_STATIC $< $(STATIC_LIB) -o $@ $(LDFLAGS)

test: $(TEST_BIN)
	./$(TEST_BIN)

clean:
	rm -rf $(BUILD_DIR)
