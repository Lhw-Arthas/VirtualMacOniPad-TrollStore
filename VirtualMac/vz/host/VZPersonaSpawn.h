#ifndef VZ_PERSONA_SPAWN_H
#define VZ_PERSONA_SPAWN_H

#include <spawn.h>
#include <sys/types.h>

typedef enum {
    VZInstallLauncher,
    VZVirtualMachineService,
    VZInstallationService,
} VZBundledProcess;

// Only the three bundled entry points may be launched with this identity.
// All failures are errno values, including a missing or denied persona.
int VZSpawnBundledProcess(pid_t *pid, VZBundledProcess process,
                          const posix_spawn_file_actions_t *actions,
                          char *const argv[]);

// Only the installation host supplies a per-spawn receipt descriptor.
int VZSpawnBundledProcessWithReceipt(pid_t *pid, VZBundledProcess process,
                                      const posix_spawn_file_actions_t *actions,
                                      char *const argv[], int receiptFD);

#endif
