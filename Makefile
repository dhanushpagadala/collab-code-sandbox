CXX      = g++
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra
TARGET   = sandbox_engine

all: $(TARGET)

$(TARGET): main.cpp sandbox.cpp sandbox.hpp
	$(CXX) $(CXXFLAGS) -o $(TARGET) main.cpp sandbox.cpp

clean:
	rm -f $(TARGET)

.PHONY: all clean
