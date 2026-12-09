/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * modem_common.h - Shared low-level helpers for standalone XRING O1 / MTK T800
 * GPL-2.0-only host control daemons (mere aggregation; IPC-only boundary).
 *
 * Hardening invariants:
 *   - Zero chmod/fchmod/fchmodat calls (permissions governed by umask + open mode)
 *   - Zero runtime abort()/assert() calls
 *   - Zero thread-local storage (__emutls_get_address=0)
 *   - Strict little-endian unaligned-safe wire helpers (zero UBSan alignment faults)
 *   - Event-driven self-pipe signal wakeup for poll(-1) zero busy-wait loops
 */
#ifndef XRING_MODEM_COMMON_H
#define XRING_MODEM_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MODEM_IPC_HDR_SIZE      16u
#define MODEM_IPC_MAX_PAYLOAD   65536u
#define MODEM_MAX_PATH_LEN      512u

/* Generic 16-byte IPC header carried over AF_UNIX SOCK_SEQPACKET sockets */
typedef struct {
    uint32_t magic;
    uint16_t opcode;
    uint16_t flags;
    uint32_t seq;
    uint32_t payload_len;
} modem_ipc_hdr_t;

_Static_assert(sizeof(modem_ipc_hdr_t) == MODEM_IPC_HDR_SIZE,
               "modem_ipc_hdr_t must be exactly 16 bytes");
_Static_assert(offsetof(modem_ipc_hdr_t, magic) == 0u, "magic offset");
_Static_assert(offsetof(modem_ipc_hdr_t, opcode) == 4u, "opcode offset");
_Static_assert(offsetof(modem_ipc_hdr_t, flags) == 6u, "flags offset");
_Static_assert(offsetof(modem_ipc_hdr_t, seq) == 8u, "seq offset");
_Static_assert(offsetof(modem_ipc_hdr_t, payload_len) == 12u, "payload_len offset");

#define MODEM_IPC_FLAG_RESP     0x0001u
#define MODEM_IPC_FLAG_EVENT    0x0002u
#define MODEM_IPC_FLAG_ERROR    0x0004u

/*
 * Transport endpoint abstracting:
 *   - Real char devices: "/dev/wwanD0*"
 *   - Virtual AF_UNIX SOCK_SEQPACKET peer: "unix:/path/to/sock"
 *   - Pre-opened inherited fd (e.g. socketpair): "fd:N"
 *   - Virtual FIFO pair (byte-stream framed with 4B LE len): "fifo:/rx,/tx"
 */
typedef enum {
    MODEM_EP_NONE = 0,
    MODEM_EP_CHARDEV = 1,
    MODEM_EP_UNIX_SEQPACKET = 2,
    MODEM_EP_INHERITED_FD = 3,
    MODEM_EP_FIFO_PAIR = 4
} modem_ep_kind_t;

typedef struct {
    modem_ep_kind_t kind;
    int rx_fd;
    int tx_fd;
    bool owns_fds;
    char spec[MODEM_MAX_PATH_LEN];
} modem_endpoint_t;

/* Signal self-pipe codes */
#define MODEM_SIG_STOP  1u
#define MODEM_SIG_USR1  2u

/* Unaligned-safe little-endian helpers */
static inline uint16_t modem_get_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t modem_get_le32(const uint8_t *p)
{
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline void modem_put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void modem_put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

void modem_secure_zero(void *ptr, size_t len);
int modem_copy_str(char *dst, size_t dst_cap, const char *src);
uint64_t modem_now_monotonic_ms(void);
int modem_parse_i64_range(const char *s, int64_t min_val, int64_t max_val, int64_t *out);
int modem_parse_u64_range(const char *s, uint64_t min_val, uint64_t max_val, uint64_t *out);

/* Async-signal-safe self-pipe setup (SIGINT, SIGTERM, SIGUSR1; ignores SIGPIPE) */
int modem_signal_pipe_init(int pipe_fds[2]);
void modem_signal_pipe_close(int pipe_fds[2]);

/* Segmented O_PATH|O_DIRECTORY|O_NOFOLLOW parent directory walk (0711-safe) */
int modem_open_parent_dir_nofollow(const char *path, int *out_dirfd,
                                   char *out_base, size_t base_cap);

/* Exclusive PID lockfile (uses open mode 0600 + flock; zero chmod/fchmod) */
int modem_acquire_lockfile(const char *path);
void modem_release_lockfile(int fd, const char *path);

/* Atomic status snapshot write (open 0644 + rename; zero chmod/fchmod) */
int modem_write_file_atomic(const char *path, const char *data, size_t len);

/* Safe full read/write helpers with EINTR retry */
ssize_t modem_read_exact(int fd, uint8_t *buf, size_t len);
ssize_t modem_write_all(int fd, const uint8_t *buf, size_t len);

/* Endpoint lifecycle and packet I/O */
void modem_ep_init(modem_endpoint_t *ep);
int modem_ep_open(modem_endpoint_t *ep, const char *spec);
void modem_ep_close(modem_endpoint_t *ep);
bool modem_ep_is_open(const modem_endpoint_t *ep);
/*
 * Returns:
 *   >0 : received message bytes
 *    0 : clean EOF / peer hangup
 *   -EAGAIN : no complete frame ready (non-blocking)
 *   <0 : negative errno on error
 */
ssize_t modem_ep_recv_msg(modem_endpoint_t *ep, uint8_t *buf, size_t cap);
ssize_t modem_ep_send_msg(modem_endpoint_t *ep, const uint8_t *buf, size_t len);

/* AF_UNIX SOCK_SEQPACKET server/client helpers with SO_PEERCRED check */
int modem_ipc_listen(const char *sock_path, int backlog);
void modem_ipc_unlink_sock(const char *sock_path);
int modem_ipc_accept_checked(int srv_fd, int64_t allow_uid, uid_t *out_uid, pid_t *out_pid);
int modem_ipc_send_frame(int fd, uint32_t magic, uint16_t opcode, uint16_t flags,
                         uint32_t seq, const uint8_t *payload, uint32_t payload_len);
ssize_t modem_ipc_recv_frame(int fd, uint32_t expected_magic, modem_ipc_hdr_t *out_hdr,
                             uint8_t *payload_buf, size_t payload_cap);

#ifdef __cplusplus
}
#endif

#endif /* XRING_MODEM_COMMON_H */
