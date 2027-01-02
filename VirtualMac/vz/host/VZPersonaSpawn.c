#include "VZPersonaSpawn.h"
#include "VZRuntimeEnvironment.h"

#include <dlfcn.h>
#include <stdint.h>
#include <unistd.h>

#ifndef POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE
#define POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE 0x1u
#endif

// These interfaces are private on iPadOS. Resolve all three together so
// the public SDK can link the app and a missing setter fails closed.
static int VZSetRootPersona(posix_spawnattr_t *attributes)
{
    typedef int (*SetPersona)(const posix_spawnattr_t *, uid_t, uint32_t);
    typedef int (*SetUID)(const posix_spawnattr_t *, uid_t);
    typedef int (*SetGID)(const posix_spawnattr_t *, gid_t);
    SetPersona setPersona = (SetPersona)dlsym(RTLD_DEFAULT, "posix_spawnattr_set_persona_np");
    SetUID setUID = (SetUID)dlsym(RTLD_DEFAULT, "posix_spawnattr_set_persona_uid_np");
    SetGID setGID = (SetGID)dlsym(RTLD_DEFAULT, "posix_spawnattr_set_persona_gid_np");
    if (!setPersona || !setUID || !setGID)
        return ENOTSUP;

    // Persona ID and POSIX user ID are separate fields.
    const uid_t systemPersona = 99;
    int result = setPersona(attributes, systemPersona, POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE);
    if (!result)
        result = setUID(attributes, 0);
    if (!result)
        result = setGID(attributes, 0);
    return result;
}

int VZSpawnBundledProcess(pid_t *pid, VZBundledProcess process,
                          const posix_spawn_file_actions_t *actions,
                          char *const argv[])
{
    return VZSpawnBundledProcessWithReceipt(pid, process, actions, argv, -1);
}

int VZSpawnBundledProcessWithReceipt(pid_t *pid, VZBundledProcess process,
                                      const posix_spawn_file_actions_t *actions,
                                      char *const argv[], int receiptFD)
{
    const char *relative;
    switch (process) {
        case VZInstallLauncher: relative = VZ_LAUNCHER_RELATIVE; break;
        case VZVirtualMachineService: relative = VZ_VMM_RELATIVE; break;
        case VZInstallationService: relative = VZ_INSTALLATION_RELATIVE; break;
        default: return EINVAL;
    }
    char path[PATH_MAX];
    int result = VZChildPath(path, sizeof(path), "VZ_RUNTIME_ROOT", relative);
    if (result)
        return result;
    if (!pid || !argv || !argv[0] || strcmp(argv[0], path) != 0)
        return EINVAL;
    char resolved[PATH_MAX], bundle[PATH_MAX];
    const char *runtimeRoot = getenv("VZ_RUNTIME_ROOT");
    if (!runtimeRoot)
        return EINVAL;
    if (!realpath(path, resolved) || !realpath(runtimeRoot, bundle))
        return errno;
    size_t length = strlen(bundle);
    if (strncmp(resolved, bundle, length) || resolved[length] != '/' ||
        strcmp(resolved + length + 1, relative) != 0)
        return EPERM;

    // Explicit allowlist. In particular, do not pass executable search paths
    // or injection variables from the host to a service.
    static const char *const keys[] = {
        "HOME", "TMPDIR", "LANG", "CFFIXED_USER_HOME",
        "VZ_DOCUMENTS_ROOT", "VZ_RUNTIME_ROOT", "VZ_STORAGE_ROOT", "VZ_LOG_ROOT",
        "VZ_RUN_ROOT", "VZ_PAIR_ROOT", "VZ_VMM_BIN", "VZ_INSTALLATION_BIN", "VZ_AVP_BOOTER",
        "VZ_DEBUG_LOGGING", "VZ_METAL_BC_SUPPORT", "VZ_GUEST_RUNTIME_POLICY",
        "VZ_INSTALLATION_ENDPOINT_FILE", "VZ_VMM_ENDPOINT_FILE", "VZ_VMM_STDERR_LOG",
        "VMMHOOK_FAKE_USB", "VMMHOOK_TRACE_USB", "VMMHOOK_TRACE_IOKIT",
        "VMMHOOK_TRACE_VCPU_LIMIT", "VMMHOOK_TRACE_XPC_LIMIT",
        "VMM_NATIVE_TOUCH_ENABLED", "VMM_NATIVE_TOUCH_UUID",
        "VMM_FACTORY_SETTLE_USEC", "VMM_FACTORY_LONG_STOP", "VMM_FACTORY_LONG_SETTLE_USEC",
        "PVG_LARGE_TASK_COUNT", "PVG_LARGE_TASK_RESERVATION_MB", "PVG_METALLIB_FALLBACK",
        "PVG_MIN_TASK_RESERVATION_MB", "PVG_TASK_OVERFLOW_MB", "PVG_TASK_RESERVATION_MB",
        "PVG_TRACE", "PVG_TRACE_METHODS",
        "INSTALL_USB_POLL_US", "INSTALL_USB_TRACE_TRANSFERS",
    };
    const size_t count = sizeof(keys) / sizeof(keys[0]);
    char *envp[sizeof(keys) / sizeof(keys[0]) + 2] = {0};
    size_t used = 0;
    for (size_t i = 0; i < count; ++i) {
        if (process != VZInstallLauncher && !strcmp(keys[i], "VZ_PAIR_ROOT"))
            continue;
        const char *value = getenv(keys[i]);
        if (!value)
            continue;
        if (asprintf(&envp[used], "%s=%s", keys[i], value) < 0) {
            result = ENOMEM;
            break;
        }
        ++used;
    }
    // Never take the descriptor from the app environment or pass it to XPC.
    char receipt[sizeof(VZ_RECEIPT_ENV) + 16];
    if (!result && process == VZInstallLauncher && receiptFD > STDERR_FILENO) {
        snprintf(receipt, sizeof(receipt), VZ_RECEIPT_ENV "=%d", receiptFD);
        envp[used] = receipt;  // Stack storage, excluded from the free loop.
    }
    posix_spawnattr_t attributes;
    if (!result && !(result = posix_spawnattr_init(&attributes))) {
        result = VZSetRootPersona(&attributes);
        if (!result)
            result = posix_spawn(pid, path, actions, &attributes, argv, envp);
        posix_spawnattr_destroy(&attributes);
    }
    while (used)
        free(envp[--used]);
    return result;
}
