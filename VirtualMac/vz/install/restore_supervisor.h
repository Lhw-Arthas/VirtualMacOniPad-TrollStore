#pragma once

int launcher_event(const char *format, ...) __attribute__((format(printf, 1, 2)));
int supervise_restore(const char *tool, char **args);
