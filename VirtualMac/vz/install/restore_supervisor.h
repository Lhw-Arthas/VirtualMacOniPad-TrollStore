#pragma once

// Private mux stream. Optional 'P' and a single W/D/F byte for the initializer,
// then 'E' and one local ABI record for main. Each marker can survive a lost
// result. Neither stage uses the 'R' handshake or the UIKit launcher receipt.
typedef struct {
    int outcome; // W = complete, D = descriptor rejected, F = format/write failure
    int error;
    int written;
    int expected;
} MuxEntryResult;

int launcher_event(const char *format, ...) __attribute__((format(printf, 1, 2)));
int supervise_restore(const char *tool, char **args);
