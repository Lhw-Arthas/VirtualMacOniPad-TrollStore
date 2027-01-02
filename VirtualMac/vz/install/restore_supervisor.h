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

// Local to the launcher. A positive child identifies a waitpid status collected
// before any mux teardown signal after a broken startup channel.
typedef struct {
    int child;
    int status;
} MuxStartupExit;

int launcher_event(const char *format, ...) __attribute__((format(printf, 1, 2)));
int supervise_restore(const char *tool, char **args, MuxStartupExit *startupExit);
