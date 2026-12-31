// SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only
// Local USBMux pairing backend. Only the bundled MobileDevice client and
// guest negotiate trust. No host records, synthetic certificates or pairing UI.
#include "../../host/VZRuntimeEnvironment.h"
#include "pairing.h"
#include <conf.h>
#include <stdbool.h>
#include <uuid/uuid.h>

static int directory = -1;
static uuid_string_t buid;

static int record_name(const char *id, char name[NAME_MAX + 1])
{
    if (!id || !*id || strlen(id) > 128 ||
        id[strspn(id, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-")])
        return -EINVAL;
    snprintf(name, NAME_MAX + 1, "%s.plist", id);
    return 0;
}

static int read_private(const char *name, char **data, uint64_t *length)
{
    *data = NULL;
    *length = 0;
    int fd = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    struct stat st;
    int result = -EINVAL;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
        st.st_uid == geteuid() && !(st.st_mode & 0077) &&
        st.st_size > 0 && st.st_size <= 65536) {
        size_t n = (size_t)st.st_size, done = 0;
        char *bytes = malloc(n + 1);
        result = bytes ? -EIO : -ENOMEM;
        while (bytes && done < n) {
            ssize_t used = read(fd, bytes + done, n - done);
            if (used < 0 && errno == EINTR)
                continue;
            if (used <= 0)
                break;
            done += (size_t)used;
        }
        if (done == n) {
            bytes[n] = 0;
            *data = bytes;
            *length = n;
            result = 0;
        } else {
            free(bytes);
        }
    }
    close(fd);
    return result;
}

// The launcher serializes restore sessions. A crash can leave only this
// staging file, never a partially written BUID or committed record.
static int save_private(const char *name, const char *data, size_t size)
{
    const char *pending = ".pending";
    int fd = openat(directory, pending, O_CREAT | O_WRONLY | O_EXCL |
                    O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return -errno;
    int result = 0;
    while (size) {
        ssize_t n = write(fd, data, size);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            result = n ? -errno : -EIO;
            break;
        }
        data += n;
        size -= (size_t)n;
    }
    if (!result && fsync(fd))
        result = -errno;
    if (close(fd) && !result)
        result = -errno;
    if (!result && renameat(directory, pending, directory, name))
        result = -errno;
    if (result)
        unlinkat(directory, pending, 0);
    return result;
}

int pairing_open(void)
{
    const char *root = getenv("VZ_PAIR_ROOT");
    if (!root || root[0] != '/')
        return -EINVAL;
    directory = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0)
        return -errno;
    struct stat st;
    if (fstat(directory, &st) || (st.st_mode & 0077))
        return -EACCES;
    if (unlinkat(directory, ".pending", 0) && errno != ENOENT)
        return -errno;
    char *saved = NULL;
    uint64_t length = 0;
    uuid_t id;
    int result = read_private("SystemBUID", &saved, &length);
    if (result == -ENOENT) {
        uuid_generate_random(id);
        uuid_unparse_upper(id, buid);
        return save_private("SystemBUID", buid, strlen(buid));
    }
    if (result)
        return result;
    if (length != sizeof(buid) - 1 || uuid_parse(saved, id))
        result = -EINVAL;
    else
        uuid_unparse_upper(id, buid);
    free(saved);
    return result;
}

void pairing_close(void)
{
    if (directory >= 0)
        close(directory);
    directory = -1;
}

void config_get_system_buid(char **out)
{
    *out = strdup(buid);
}

int config_get_device_record(const char *id, char **bytes, uint64_t *length)
{
    char name[NAME_MAX + 1];
    int result = record_name(id, name);
    return result ? result : read_private(name, bytes, length);
}

int config_set_device_record(const char *id, char *bytes, uint64_t length)
{
    char name[NAME_MAX + 1];
    if (record_name(id, name) || !bytes || !length || length > 65536)
        return -EINVAL;
    plist_t record = NULL;
    plist_from_memory(bytes, (uint32_t)length, &record, NULL);
    bool valid = record && plist_get_node_type(record) == PLIST_DICT;
    plist_free(record);
    return valid ? save_private(name, bytes, (size_t)length) : -EINVAL;
}

int config_remove_device_record(const char *id)
{
    char name[NAME_MAX + 1];
    if (record_name(id, name))
        return -EINVAL;
    return unlinkat(directory, name, 0) ? -errno : 0;
}
