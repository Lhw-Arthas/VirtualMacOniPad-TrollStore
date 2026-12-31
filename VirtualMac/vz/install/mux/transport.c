// SPDX-License-Identifier: GPL-2.0-only OR GPL-3.0-only
// usbmuxd USB backend for one virtual RestoreOS device. The VMM owns USB
// configuration and the first version exchange. DFU stays with MobileDevice.
#include "../../host/usb_restore_bridge.h"
#include "transport.h"
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <stdbool.h>
#include <device.h>
#include <preflight.h>

struct usb_device {
    uint32_t generation;
    uint16_t max_packet;
    char serial[256];
    int input;
    bool starting;
    int error;
};
static struct usb_device guest = { .input = -1 };

static int transfer(int fd, void *data, size_t length, bool sending)
{
    char *ptr = data;
    while (length) {
        ssize_t n = sending ? write(fd, ptr, length) : read(fd, ptr, length);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return n ? errno : EPIPE;
        ptr += n;
        length -= (size_t)n;
    }
    return 0;
}

// Each bridge connection carries exactly one operation. Leave bulk IN
// outstanding in poll() so client traffic, ACK timers and OUT can progress.
static int submit(struct vz_usb_bridge_request request, const void *payload, int *out)
{
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    int error = VZUSBBridgePath(address.sun_path, sizeof(address.sun_path));
    if (error)
        return error;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return errno;
    struct timeval timeout = { .tv_sec = 2 + request.timeout_ms / 1000 };
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
        connect(fd, (struct sockaddr *)&address, sizeof(address))) {
        error = errno;
    } else {
        request.magic = VZ_USB_BRIDGE_MAGIC;
        request.version = VZ_USB_BRIDGE_VERSION;
        error = transfer(fd, &request, sizeof(request), true);
        if (!error && request.payload_length)
            error = transfer(fd, (void *)payload, request.payload_length, true);
    }
    if (error)
        close(fd);
    else
        *out = fd;
    return error;
}

static int finish(int fd, uint32_t generation, struct vz_usb_bridge_response *reply,
                  void *payload, size_t limit)
{
    int error = transfer(fd, reply, sizeof(*reply), false);
    if (!error && (reply->magic != VZ_USB_BRIDGE_MAGIC || reply->payload_length > limit))
        error = EPROTO;
    if (!error && generation && reply->device_generation != generation)
        error = ENODEV;
    if (!error)
        error = reply->status;
    if (!error && reply->payload_length)
        error = transfer(fd, payload, reply->payload_length, false);
    close(fd);
    return error;
}

static int send_bulk(struct usb_device *dev, const void *data, uint32_t count)
{
    struct vz_usb_bridge_request request = {
        .operation = VZ_USB_BRIDGE_BULK, .timeout_ms = 5000, .endpoint = 0x01,
        .transfer_length = count, .payload_length = count,
        .expected_generation = dev->generation,
    };
    int fd;
    int error = submit(request, data, &fd);
    struct vz_usb_bridge_response reply;
    return error ? error : finish(fd, dev->generation, &reply, NULL, 0);
}

int usb_send(struct usb_device *dev, const unsigned char *buf, int length)
{
    // device_add() sends one v2 version packet. VMM already sent its 2.8
    // greeting and cached the real response for our first bulk IN.
    if (dev->starting) {
        static const unsigned char version[] = {
            0,0,0,0, 0,0,0,20, 0,0,0,2, 0,0,0,0, 0,0,0,0
        };
        if (length != sizeof(version) || memcmp(buf, version, sizeof(version)))
            return -EPROTO;
        dev->starting = false;
    } else {
        if (!dev->error)
            dev->error = send_bulk(dev, buf, length);
        if (!dev->error && length && length % dev->max_packet == 0)
            dev->error = send_bulk(dev, NULL, 0);
        if (dev->error)
            return -dev->error;
    }
    // usbmuxd retains ownership on failure only.
    free((void *)buf);
    return 0;
}

static int read_serial(const struct vz_usb_bridge_response *state)
{
    uint8_t raw[255];
    struct vz_usb_bridge_request request = {
        .operation = VZ_USB_BRIDGE_CONTROL, .timeout_ms = 2000,
        .request_type = 0x80, .request = 6, .value = 0x0300 | state->serial_index,
        .index = 0x0409, .length = sizeof(raw),
        .expected_generation = state->device_generation,
    };
    int fd;
    int error = submit(request, NULL, &fd);
    struct vz_usb_bridge_response reply;
    if (!error)
        error = finish(fd, state->device_generation, &reply, raw, sizeof(raw));
    if (error)
        return error;
    if (reply.payload_length < 4 || raw[1] != 3 || raw[0] < 4 ||
        raw[0] > reply.payload_length || raw[0] % 2)
        return EPROTO;
    size_t n = 0;
    for (unsigned i = 2; i < raw[0]; i += 2) {
        if (raw[i + 1] || raw[i] < 0x20 || raw[i] > 0x7e)
            return EPROTO;
        guest.serial[n++] = (char)raw[i];
    }
    guest.serial[n] = 0;
    if (n == 24 && strspn(guest.serial, "0123456789abcdefABCDEF") == n) {
        memmove(guest.serial + 9, guest.serial + 8, 17);
        guest.serial[8] = '-';
    }
    return 0;
}

static int request_input(void)
{
    struct vz_usb_bridge_request request = {
        .operation = VZ_USB_BRIDGE_BULK, .timeout_ms = 30000,
        .endpoint = 0x81, .transfer_length = USB_MRU,
        .expected_generation = guest.generation,
    };
    return submit(request, NULL, &guest.input);
}

int mux_input_fd(void)
{
    return guest.input;
}

int mux_receive(void)
{
    unsigned char data[USB_MRU];
    struct vz_usb_bridge_response reply;
    int error = finish(guest.input, guest.generation, &reply, data, sizeof(data));
    guest.input = -1;
    if (error == ENODEV) {
        mux_detach();
        return 0;
    }
    if (error && error != ETIMEDOUT)
        return error;
    if (!error && reply.payload_length) {
        device_data_input(&guest, data, reply.payload_length);
        if (!device_get_count(1))
            return EPROTO;
    }
    return guest.error ? guest.error : request_input();
}

void mux_detach(void)
{
    if (guest.input >= 0)
        close(guest.input);
    if (guest.generation)
        device_remove(&guest);
    guest = (struct usb_device){ .input = -1 };
}

int mux_discover(void)
{
    struct vz_usb_bridge_request request = {
        .operation = VZ_USB_BRIDGE_GET_STATE, .timeout_ms = 1000,
    };
    struct vz_usb_bridge_response state = {0};
    int fd;
    int error = submit(request, NULL, &fd);
    if (!error)
        error = finish(fd, 0, &state, NULL, 0);
    // A DFU control transfer can temporarily hold the VMM control lock.
    if (error == EAGAIN || error == EWOULDBLOCK)
        return 0;
    if (error && error != ENODEV && error != ENOENT && error != ECONNREFUSED)
        return error;
    bool restore = !error && state.ready && state.vendor_id == VID_APPLE &&
        state.product_id == 0x12ac && state.device_generation;
    static uint32_t waiting;
    static uint64_t deadline;
    if (restore && !state.mux_ready) {
        if (waiting != state.device_generation) {
            waiting = state.device_generation;
            deadline = mstime64() + 20000;
        } else if (mstime64() >= deadline) {
            fprintf(stderr, "RestoreOS USBMux handshake timed out\n");
            return ETIMEDOUT;
        }
    } else {
        waiting = 0;
    }
    bool available = restore && state.mux_ready;
    if (guest.generation && (!available || state.device_generation != guest.generation))
        mux_detach();
    if (!available || guest.generation)
        return guest.error;
    if (!state.serial_index || !state.max_packet_out)
        return EPROTO;
    error = read_serial(&state);
    if (error)
        return error == ENODEV ? 0 : error;
    guest.max_packet = state.max_packet_out;
    guest.generation = state.device_generation;
    guest.starting = true;
    if (device_add(&guest) < 0) {
        guest.generation = 0;
        return EPROTO;
    }
    return request_input();
}

const char *usb_get_serial(struct usb_device *dev) { return dev->serial; }
uint32_t usb_get_location(struct usb_device *dev) { return 0x80100000U; }
uint16_t usb_get_pid(struct usb_device *dev) { return 0x12ac; }
uint64_t usb_get_speed(struct usb_device *dev) { return 480000000; }

// As in Henge's -p mode, publish RestoreOS immediately. MobileDevice owns
// the restore session and uses the daemon's local pair-record protocol.
void preflight_worker_device_add(struct device_info *info) { client_device_add(info); }
void preflight_device_remove_cb(void *unused) {}
int usb_process_timeout(int msec) { return 0; } // OUT is synchronous.
