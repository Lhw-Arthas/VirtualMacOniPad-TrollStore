#pragma once

// Private launcher/mux stream: one 'E' byte followed by one local ABI record.
// Kept separate from the 'R' handshake and from the UIKit launcher receipt.
typedef struct {
    int outcome; // W = complete, D = descriptor rejected, F = format/write failure
    int error;
    int written;
    int expected;
} MuxEntryResult;

int launcher_event(const char *format, ...) __attribute__((format(printf, 1, 2)));
int supervise_restore(const char *tool, char **args);
