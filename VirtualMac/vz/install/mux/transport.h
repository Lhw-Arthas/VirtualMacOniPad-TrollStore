#pragma once
#include <stdint.h>

int mux_input_fd(void);
int mux_receive(void);
int mux_discover(void);
void mux_detach(void);
