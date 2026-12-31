CXX ?= g++
CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra -Wpedantic -Iinclude

TARGET := ot-sentinel
SRCS := src/main.cpp src/ics_protocols.cpp

all: $(TARGET)

$(TARGET): $(SRCS) include/ics_protocols.hpp
	$(CXX) $(CXXFLAGS) $(SRCS) -o $(TARGET)

test: $(TARGET)
	./$(TARGET) --self-test

demo: $(TARGET)
	python3 tools/generate_sample_pcap.py samples/substation_modbus_s7.pcap
	./$(TARGET) --pcap samples/substation_modbus_s7.pcap --allow-src 10.10.2.5 --json hmi/sample-telemetry.json

clean:
	rm -f $(TARGET) $(TARGET).exe

.PHONY: all test demo clean
