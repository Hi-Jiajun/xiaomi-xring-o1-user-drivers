/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xrisp_raw_ctl_main.c - Standalone independent CLI probe and 14-bit RAW /
 * DNG / PGM16 exploration tool for XRING O1 ISP CDI (TOPIC_PPM 0x02).
 *
 * Exit codes:
 *   0 = success
 *   1 = runtime / protocol / I/O failure
 *   2 = invalid CLI usage or numeric argument
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xrisp_cdi.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_INPUT_FILE_BYTES (64u * 1024u * 1024u)
#define DEFAULT_META_IOVA    0x41000000ULL
#define DEFAULT_RAW_IOVA     0x42000000ULL

static void print_usage(FILE *fp)
{
    fprintf(fp,
            "xrisp-raw-ctl %s (XRING O1 independent TOPIC_PPM 0x02 RAW14 CLI)\n"
            "Usage:\n"
            "  xrisp-raw-ctl --version | --help\n"
            "  xrisp-raw-ctl list-opcodes [--json]\n"
            "  xrisp-raw-ctl probe (--unix <sock> | --v4l2 <dev> | --fd <n> | --dry-run | --mock)\n"
            "                      [--cam <0..3> | --cam-id <0..3>] [--timeout-ms <ms>]\n"
            "                      [--sensormodule <path>] [--fuse-id <ascii>]\n"
            "                      [--power-sensor] [--cam3-bob2-mldo6] [--cis-only] [--ois-fw <path>]\n"
            "                      [--edr-dev <path>] [--mock-fault <mode>]\n"
            "                      [--require-sensor] [--diag] [--json]\n"
            "  xrisp-raw-ctl capture (--unix <sock> | --v4l2 <dev> | --fd <n>)\n"
            "                        [--cam-id <0..5>] [--pipe-id <0..255>]\n"
            "                        --width <w> --height <h> [--bits <14|10>]\n"
            "                        [--stride <bytes>] [--bayer <rggb|grbg|gbrg|bggr>]\n"
            "                        [--black-level <n>] [--exposure-ns <ns>] [--iso <n>]\n"
            "                        [--bypass-mask <1..15|0x1..0xf>] [--frames <1..64>]\n"
            "                        [--meta-iova <hex>] [--raw-iova <hex>]\n"
            "                        [--fast-msg-type <n>] [--allow-non-raw14]\n"
            "                        [--out-raw16 <path>] [--out-pgm <path>] [--out-dng <path>]\n"
            "                        [--timeout-ms <ms>] [--json]\n"
            "  xrisp-raw-ctl capture-raw10 (--v4l2 <dev> | --dry-run | --mock)\n"
            "                              --sensormodule <path> --default-tuning-bin <path>\n"
            "                              [--sensor-tuning-bin <path>]\n"
            "                              [--cam <0..3> | --cam-id <0..3>] [--sensor-mode <0..63>]\n"
            "                              [--width <w>] [--height <h>] [--stride <bytes>]\n"
            "                              [--format <packed|unpacked>]\n"
            "                              [--plain16-align <auto|lsb|msb|raw16>]\n"
            "                              [--bayer <rggb|grbg|gbrg|bggr>]\n"
            "                              [--black-level <n>] [--white-level <n>]\n"
            "                              [--intent <0..2>] [--port-id <n>]\n"
            "                              [--with-ae-link | --no-ae-link]\n"
            "                              [--with-eeprom] [--ois-fw <path>]\n"
            "                              [--power-sensor] [--cam3-bob2-mldo6] [--fuse-id <ascii>]\n"
            "                              [--edr-dev <path>] [--timeout-ms <10..5000>]\n"
            "                              [--out-raw <path>] [--out-raw16 <path>]\n"
            "                              [--out-pgm <path>] [--out-dng <path>]\n"
            "                              [--out-preview-pgm <path>] [--out-preview-ppm <path>]\n"
            "                              [--demosaic-scale <1..64>] [--demosaic-shift <0..6>]\n"
            "                              [--mock-partial-meta <0..4>] [--mock-resv-bytes <n>]\n"
            "                              [--mock-inter-bufs <0..32>] [--json]\n"
            "  xrisp-raw-ctl unpack-raw --in <mipi.raw> --width <w> --height <h>\n"
            "                           [--cam <0..3> | --cam-id <0..3>] [--bits <14|10>]\n"
            "                           [--format <packed|unpacked>]\n"
            "                           [--plain16-align <auto|lsb|msb|raw16>] [--stride <bytes>]\n"
            "                           [--bayer <rggb|grbg|gbrg|bggr>]\n"
            "                           [--black-level <n>] [--white-level <n>]\n"
            "                           [--shift <0..6>] [--out-raw16 <path>]\n"
            "                           [--out-pgm <path>] [--out-dng <path>]\n"
            "  xrisp-raw-ctl build-bypass --base-iova <hex> --out <slab.bin>\n"
            "                             [--cam-id <0..5>] [--pipe-id <0..255>]\n"
            "                             [--width <w>] [--height <h>] [--bits <14|10>]\n"
            "                             [--bayer <pat>] [--black-level <n>]\n"
            "                             [--exposure-ns <ns>] [--iso <n>]\n"
            "                             [--bypass-mask <mask>] [--allow-non-raw14]\n"
            "  xrisp-raw-ctl inspect-sensormodule --in <file.bin> [--json]\n"
            "  xrisp-raw-ctl validate-dng --in <file.dng> [--json]\n",
            XRISP_CDI_VERSION_STR);
}

#if !defined(O_PATH) && defined(__linux__) && \
    (defined(__aarch64__) || defined(__x86_64__) || defined(__arm__) || \
     defined(__i386__) || defined(__riscv))
#define O_PATH 010000000 /* Linux ABI 0x200000 */
#endif

#ifdef O_PATH
#define XRISP_CLI_OPEN_DIR_FLAGS (O_PATH | O_DIRECTORY | O_CLOEXEC)
#else
#define XRISP_CLI_OPEN_DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_CLOEXEC)
#endif

static int open_parent_dir_nofollow_cli(const char *path, int *out_dirfd,
                                        char *out_base, size_t base_cap)
{
    const char *slash;
    const char *p;
    char dir_buf[PATH_MAX];
    size_t base_len;
    int cur;

    if (!path || path[0] == '\0' || !out_dirfd || !out_base || base_cap < 2u)
        return -EINVAL;
    *out_dirfd = -1;
    out_base[0] = '\0';

    slash = strrchr(path, '/');
    if (!slash) {
        base_len = strlen(path);
        if (base_len == 0u || base_len >= base_cap || base_len > (size_t)NAME_MAX)
            return -ENAMETOOLONG;
        if (strcmp(path, ".") == 0 || strcmp(path, "..") == 0)
            return -EINVAL;
        cur = open(".", XRISP_CLI_OPEN_DIR_FLAGS);
        if (cur < 0)
            return -errno;
        memcpy(out_base, path, base_len + 1u);
        *out_dirfd = cur;
        return 0;
    }

    base_len = strlen(slash + 1);
    if (base_len == 0u)
        return -EISDIR;
    if (base_len >= base_cap || base_len > (size_t)NAME_MAX)
        return -ENAMETOOLONG;
    if (strcmp(slash + 1, ".") == 0 || strcmp(slash + 1, "..") == 0)
        return -EINVAL;

    if (slash == path) {
        cur = open("/", XRISP_CLI_OPEN_DIR_FLAGS);
        if (cur < 0)
            return -errno;
        memcpy(out_base, slash + 1, base_len + 1u);
        *out_dirfd = cur;
        return 0;
    }

    {
        size_t dlen = (size_t)(slash - path);
        if (dlen >= sizeof(dir_buf))
            return -ENAMETOOLONG;
        memcpy(dir_buf, path, dlen);
        dir_buf[dlen] = '\0';
    }

    p = dir_buf;
    if (p[0] == '/') {
        cur = open("/", XRISP_CLI_OPEN_DIR_FLAGS);
        while (*p == '/')
            ++p;
    } else {
        cur = open(".", XRISP_CLI_OPEN_DIR_FLAGS);
    }
    if (cur < 0)
        return -errno;

    while (*p != '\0') {
        const char *seg = p;
        char name[NAME_MAX + 1];
        size_t slen;
        int next;

        while (*p != '\0' && *p != '/')
            ++p;
        slen = (size_t)(p - seg);
        while (*p == '/')
            ++p;
        if (slen == 0u || (slen == 1u && seg[0] == '.'))
            continue;
        if (slen >= sizeof(name)) {
            close(cur);
            return -ENAMETOOLONG;
        }
        memcpy(name, seg, slen);
        name[slen] = '\0';
        next = openat(cur, name, XRISP_CLI_OPEN_DIR_FLAGS | O_NOFOLLOW);
        if (next < 0) {
            int err = errno;
            if (err == ENOTDIR) {
                struct stat lst;
                if (fstatat(cur, name, &lst, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(lst.st_mode))
                    err = ELOOP;
            }
            close(cur);
            return -err;
        }
        close(cur);
        cur = next;
    }

    memcpy(out_base, slash + 1, base_len + 1u);
    *out_dirfd = cur;
    return 0;
}

static int read_file_bounded(const char *path, size_t max_bytes, uint8_t **out_buf, size_t *out_len)
{
    char base[NAME_MAX + 1];
    int dirfd = -1;
    int fd;
    int rc;
    struct stat st;
    uint8_t *buf;
    uint8_t extra = 0u;
    ssize_t tail_r;
    size_t sz;
    size_t off = 0u;

    if (!path || path[0] == '\0' || !out_buf || !out_len)
        return -EINVAL;
    *out_buf = NULL;
    *out_len = 0u;

    rc = open_parent_dir_nofollow_cli(path, &dirfd, base, sizeof(base));
    if (rc != 0)
        return rc;

    fd = openat(dirfd, base, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    rc = (fd < 0) ? -errno : 0;
    close(dirfd);
    if (fd < 0)
        return rc;
    if (fstat(fd, &st) != 0) {
        rc = -errno;
        close(fd);
        return rc;
    }
    if (S_ISDIR(st.st_mode)) {
        close(fd);
        return -EISDIR;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (st.st_size <= 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        close(fd);
        return (st.st_size <= 0) ? -EBADMSG : -EFBIG;
    }

    sz = (size_t)st.st_size;
    buf = (uint8_t *)malloc(sz);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }

    while (off < sz) {
        ssize_t r = read(fd, buf + off, sz - off);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            rc = -errno;
            free(buf);
            close(fd);
            return rc;
        }
        if (r == 0) {
            free(buf);
            close(fd);
            return -EIO;
        }
        off += (size_t)r;
    }

    do {
        tail_r = read(fd, &extra, 1u);
    } while (tail_r < 0 && errno == EINTR);
    if (tail_r != 0) {
        rc = (tail_r < 0) ? -errno : -EIO;
        free(buf);
        close(fd);
        return rc;
    }

    close(fd);
    *out_buf = buf;
    *out_len = sz;
    return 0;
}

static int format_frame_path(const char *tmpl, uint32_t frame_idx, uint32_t total_frames,
                             char *out, size_t cap)
{
    const char *slash;
    const char *dot;
    int n;

    if (!tmpl || !out || cap == 0u)
        return -EINVAL;
    if (total_frames <= 1u) {
        n = snprintf(out, cap, "%s", tmpl);
        return (n > 0 && (size_t)n < cap) ? 0 : -ENAMETOOLONG;
    }

    slash = strrchr(tmpl, '/');
    dot = strrchr(tmpl, '.');
    {
        const char *name_start = slash ? (slash + 1) : tmpl;
        if (dot && dot > name_start) {
            size_t prefix = (size_t)(dot - tmpl);
            if (prefix >= cap || prefix > (size_t)INT_MAX)
                return -ENAMETOOLONG;
            n = snprintf(out, cap, "%.*s_f%04u%s", (int)prefix, tmpl, frame_idx, dot);
        } else {
            n = snprintf(out, cap, "%s_f%04u", tmpl, frame_idx);
        }
    }
    return (n > 0 && (size_t)n < cap) ? 0 : -ENAMETOOLONG;
}

static int open_transport(const char *unix_path, const char *v4l2_path, int fd_arg,
                          uint32_t timeout_ms, xrisp_cdi_session_t **out_sess)
{
    int modes = (unix_path != NULL) + (v4l2_path != NULL) + (fd_arg >= 0);
    if (modes != 1) {
        fprintf(stderr, "error: specify exactly one of --unix, --v4l2, or --fd\n");
        return -EINVAL;
    }
    if (unix_path)
        return xrisp_cdi_open_unix_socket(unix_path, timeout_ms, out_sess);
    if (v4l2_path)
        return xrisp_cdi_open_v4l2(v4l2_path, XRISP_BOOT_NORMAL, timeout_ms, out_sess);
    return xrisp_cdi_open_vdev_fd(fd_arg, false, timeout_ms, out_sess);
}

static int cmd_list_opcodes(int argc, char **argv)
{
    bool as_json = false;
    size_t count = 0u;
    const xrisp_ppm_opcode_desc_t *tbl = xrisp_ppm_opcode_table(&count);
    size_t i;

    for (i = 0u; i < (size_t)argc; ++i) {
        if (strcmp(argv[i], "--json") == 0) {
            as_json = true;
        } else {
            fprintf(stderr, "error: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (as_json) {
        printf("{\"topic\":2,\"count\":%zu,\"opcodes\":[", count);
        for (i = 0u; i < count; ++i) {
            printf("%s{\"dir\":\"%s\",\"opcode\":%u,\"hex\":\"0x%x\",\"name\":\"%s\"}",
                   (i == 0u) ? "" : ",",
                   (tbl[i].dir == XRISP_PPM_DIR_AP_TO_ISP) ? "AP_TO_ISP" : "ISP_TO_AP",
                   tbl[i].opcode, tbl[i].opcode, tbl[i].name);
        }
        printf("]}\n");
    } else {
        printf("TOPIC_PPM (0x02) verified opcodes: %zu\n", count);
        for (i = 0u; i < count; ++i) {
            printf("  %-9s  0x%05x  %s\n",
                   (tbl[i].dir == XRISP_PPM_DIR_AP_TO_ISP) ? "AP->ISP" : "ISP->AP",
                   tbl[i].opcode, tbl[i].name);
        }
    }
    return 0;
}

static void print_json_str(const char *s)
{
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    putchar('"');
    for (; *p != '\0'; ++p) {
        if (*p == '"' || *p == '\\') {
            putchar('\\');
            putchar((int)*p);
        } else if (*p >= 0x20u && *p <= 0x7eu) {
            putchar((int)*p);
        } else {
            printf("\\u%04x", (unsigned)*p);
        }
    }
    putchar('"');
}

typedef enum cli_mock_fault {
    CLI_MOCK_FAULT_NONE       = 0,
    CLI_MOCK_FAULT_CIS_FAIL   = 1,
    CLI_MOCK_FAULT_OIS_FAIL   = 2,
    CLI_MOCK_FAULT_FW_PANIC   = 3,
    CLI_MOCK_FAULT_WDT_HANG   = 4,
    CLI_MOCK_FAULT_TIMER_HANG = 5,
    CLI_MOCK_FAULT_TIMEOUT    = 6
} cli_mock_fault_t;

static int parse_mock_fault(const char *s, cli_mock_fault_t *out)
{
    if (!s || !out)
        return -EINVAL;
    if (strcmp(s, "none") == 0)            *out = CLI_MOCK_FAULT_NONE;
    else if (strcmp(s, "cis-fail") == 0)   *out = CLI_MOCK_FAULT_CIS_FAIL;
    else if (strcmp(s, "ois-fail") == 0)   *out = CLI_MOCK_FAULT_OIS_FAIL;
    else if (strcmp(s, "fw-panic") == 0)   *out = CLI_MOCK_FAULT_FW_PANIC;
    else if (strcmp(s, "wdt-hang") == 0)   *out = CLI_MOCK_FAULT_WDT_HANG;
    else if (strcmp(s, "timer-hang") == 0) *out = CLI_MOCK_FAULT_TIMER_HANG;
    else if (strcmp(s, "timeout") == 0)    *out = CLI_MOCK_FAULT_TIMEOUT;
    else return -EINVAL;
    return 0;
}

typedef struct cli_mock_fw_ctx {
    uint8_t              *sm_work;
    size_t                sm_len;
    uint64_t              sm_iova;
    cli_mock_fault_t      fault;
    uint8_t               rsp_wire[XRISP_PPM_ISP_WIRE_SIZE];
    size_t                rsp_len;
    bool                  has_rsp;
    bool                  sim_edr_valid;
    xrisp_abi_edr_event_t sim_edr;
} cli_mock_fw_ctx_t;

/*
 * Replay isp_firmware 0x8007669c + 0x800742a4 + 0x80076724 in-place relocation
 * on a writable copy of the sensormodule buffer to verify zero R82 OOB access.
 */
static int mock_fw_replay_reloc(uint8_t *buf, size_t len, uint64_t base_iova)
{
    xrisp_sensormodule_hdr_t hdr;
    uint8_t *s7;
    size_t s7_off;
    size_t s7_len;
    uint64_t s7_iova;
    uint32_t off1, cnt, off2, off3, off4, off5;
    uint64_t off3_pos;
    int rc;

    rc = xrisp_sensormodule_validate_probe_buf(buf, len);
    if (rc != 0)
        return rc;
    rc = xrisp_sensormodule_parse_hdr(buf, len, &hdr);
    if (rc != 0)
        return rc;

    s7_off = (size_t)hdr.slot_offsets[XRISP_SMSLOT_SENSOR_I2C];
    s7 = buf + s7_off;
    s7_len = len - s7_off;
    s7_iova = base_iova + (uint64_t)s7_off;

    off1 = xrisp_get_le32(s7 + XRISP_SENSORMOD_I2C_RELOC_OFF1_POS);
    cnt = xrisp_get_le32(s7 + (size_t)off1 + 728u);
    off2 = xrisp_get_le32(s7 + (size_t)off1 + 732u);
    xrisp_put_le64(s7 + (size_t)off1 + 736u, s7_iova + (uint64_t)off2);

    off3_pos = (uint64_t)cnt * 36ULL + (uint64_t)off2;
    if (off3_pos + 4ULL > (uint64_t)s7_len)
        return -ERANGE;
    off3 = xrisp_get_le32(s7 + (size_t)off3_pos);
    off4 = xrisp_get_le32(s7 + (size_t)off3 + 8u);
    xrisp_put_le64(s7 + (size_t)off3 + 12u, s7_iova + (uint64_t)off4);

    off5 = xrisp_get_le32(s7 + (size_t)off4 + 5028u);
    xrisp_put_le64(s7 + (size_t)off4 + 5032u, s7_iova + (uint64_t)off5);
    return 0;
}

static int cli_mock_send_ppm(void *ctx, const uint8_t *wire, size_t len, uint32_t timeout_ms)
{
    cli_mock_fw_ctx_t *m = (cli_mock_fw_ctx_t *)ctx;
    xrisp_ppm_ap_msg_t req;
    xrisp_ppm_probe_cfg_t pcfg;
    xrisp_ppm_isp_msg_t rsp;
    uint32_t res_mask = XRISP_PROBE_RES_OK;
    int rc;

    (void)timeout_ms;
    m->has_rsp = false;
    m->sim_edr_valid = false;
    rc = xrisp_ppm_decode_ap(wire, len, &req);
    if (rc != 0)
        return rc;
    if (req.opcode != XRISP_OP_PROBE)
        return -EPROTO;

    /* Enforce OS4 99B ISP_PROBE contract just like real isp_firmware. */
    rc = xrisp_ppm_parse_probe(&req, &pcfg);
    if (rc != 0 || pcfg.sensor_bin_addr != m->sm_iova || pcfg.sensor_bin_size != (uint32_t)m->sm_len) {
        m->sim_edr_valid = true;
        memset(&m->sim_edr, 0, sizeof(m->sim_edr));
        m->sim_edr.type = XRISP_EDR_FW_PANIC;
        m->sim_edr.timestamp = 1000000ULL;
        memcpy(m->sim_edr.logpath, "mock_probe_bad_param", 20u);
        return -EIO;
    }
    if (pcfg.eeprom_read_size != 0u) {
        xrisp_sensormodule_meta_t sm_m;
        uint64_t a64 = ((uint64_t)pcfg.eeprom_read_size + 4095ULL) & ~4095ULL;
        if (xrisp_sensormodule_parse_meta(m->sm_work, m->sm_len, &sm_m) == 0
            && sm_m.has_eeprom != 0u
            && xrisp_eeprom_validate_read_wire(pcfg.eeprom_read_size, (uint32_t)a64,
                                               sm_m.eeprom_bus_type,
                                               sm_m.eeprom_start_addr, 0u) != 0) {
            res_mask = XRISP_PROBE_FAIL_EEPROM;
        }
    }
    if (mock_fw_replay_reloc(m->sm_work, m->sm_len, m->sm_iova) != 0) {
        m->sim_edr_valid = true;
        memset(&m->sim_edr, 0, sizeof(m->sim_edr));
        m->sim_edr.type = XRISP_EDR_FW_PANIC;
        m->sim_edr.timestamp = 1000000ULL;
        memcpy(m->sim_edr.logpath, "mock_reloc_abort", 16u);
        return -EIO;
    }

    switch (m->fault) {
    case CLI_MOCK_FAULT_FW_PANIC:
        m->sim_edr_valid = true;
        memset(&m->sim_edr, 0, sizeof(m->sim_edr));
        m->sim_edr.type = XRISP_EDR_FW_PANIC;
        m->sim_edr.timestamp = 2200000ULL;
        memcpy(m->sim_edr.logpath, "mock_fw_panic", 13u);
        return 0;
    case CLI_MOCK_FAULT_WDT_HANG:
        m->sim_edr_valid = true;
        memset(&m->sim_edr, 0, sizeof(m->sim_edr));
        m->sim_edr.type = XRISP_EDR_FW_WDT_HANG;
        m->sim_edr.timestamp = 2200000ULL;
        memcpy(m->sim_edr.logpath, "mock_wdt_hang", 13u);
        return 0;
    case CLI_MOCK_FAULT_TIMER_HANG:
        m->sim_edr_valid = true;
        memset(&m->sim_edr, 0, sizeof(m->sim_edr));
        m->sim_edr.type = XRISP_EDR_FW_TIMER_HANG;
        m->sim_edr.timestamp = 8400ULL;
        memcpy(m->sim_edr.logpath, "mock_timer_hang", 15u);
        return 0;
    case CLI_MOCK_FAULT_TIMEOUT:
        return 0;
    case CLI_MOCK_FAULT_CIS_FAIL:
        res_mask = XRISP_PROBE_FAIL_CIS;
        break;
    case CLI_MOCK_FAULT_OIS_FAIL:
        res_mask = XRISP_PROBE_FAIL_OIS;
        break;
    case CLI_MOCK_FAULT_NONE:
    default:
        break;
    }

    memset(&rsp, 0, sizeof(rsp));
    rsp.msg_id = req.msg_id;
    rsp.opcode = XRISP_RSP_PROBE;
    rsp.payload_len = 4u;
    xrisp_put_le32(rsp.payload, res_mask);
    rc = xrisp_ppm_encode_isp(&rsp, XRISP_PPM_WIRE_FIXED,
                              m->rsp_wire, sizeof(m->rsp_wire), &m->rsp_len);
    if (rc == 0)
        m->has_rsp = true;
    return rc;
}

static int cli_mock_recv_ppm(void *ctx, uint8_t *wire_buf, size_t cap,
                             size_t *out_len, uint32_t timeout_ms)
{
    cli_mock_fw_ctx_t *m = (cli_mock_fw_ctx_t *)ctx;
    (void)timeout_ms;
    if (m->sim_edr_valid)
        return -EIO;
    if (!m->has_rsp)
        return -ETIMEDOUT;
    if (cap < m->rsp_len)
        return -ENOSPC;
    memcpy(wire_buf, m->rsp_wire, m->rsp_len);
    *out_len = m->rsp_len;
    m->has_rsp = false;
    return 0;
}

static void sanitize_printable_ascii(const char *src, size_t max_in, char *dst, size_t dst_cap)
{
    size_t i = 0u;
    if (!dst || dst_cap == 0u)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    while (i < max_in && i + 1u < dst_cap && src[i] != '\0') {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c >= 0x20u && c <= 0x7eu) ? (char)c : '?';
        ++i;
    }
    dst[i] = '\0';
}

static void print_probe_diag_text(const xrisp_cdi_probe_diag_t *d)
{
    char rdesc[96];
    char safe_logpath[XRISP_EDR_LOGPATH_LEN];
    (void)xrisp_ppm_format_probe_result(d->probe_result_mask, rdesc, sizeof(rdesc));
    fprintf(stderr,
            "  diag: stage=%s err=%d elapsed_ms=%llu isp_ts_ns=%llu "
            "99b_os4=%u cleanroom_sm=%u region=%u sm_iova=0x%llx sm_size=%u "
            "rsp_rx=%u rsp_op=0x%x probe_result=0x%x(%s) sensor_detected=%u wdt_evt=%u\n",
            xrisp_probe_stage_name(d->stage), d->err_code,
            (unsigned long long)d->elapsed_ms, (unsigned long long)d->isp_ts_ns,
            (unsigned)d->used_99b_os4_payload, (unsigned)d->used_cleanroom_sensormodule,
            d->iova_region_id, (unsigned long long)d->sensor_bin_iova, d->sensor_bin_size,
            (unsigned)d->rsp_received, d->rsp_opcode, d->probe_result_mask, rdesc,
            (unsigned)d->sensor_detected, (unsigned)d->wdt_event_received);
    if (d->edr_captured) {
        sanitize_printable_ascii(d->edr_event.logpath, XRISP_EDR_LOGPATH_LEN,
                                 safe_logpath, sizeof(safe_logpath));
        fprintf(stderr,
                "  edr: type=%u(%s) sub_type=%u modid=0x%08x(%s) ts=%llu logpath=%s\n"
                "  hint: %s\n",
                (unsigned)d->edr_event.type, xrisp_edr_type_name(d->edr_event.type),
                (unsigned)d->edr_event.sub_type, d->edr_modid,
                xrisp_edr_modid_name(d->edr_modid),
                (unsigned long long)d->edr_event.timestamp, safe_logpath,
                xrisp_edr_diag_hint(d->edr_modid));
    } else if (d->err_code != 0) {
        fprintf(stderr,
                "  hint: %s\n",
                xrisp_edr_diag_hint(d->wdt_event_received ? XRISP_MODID_ISP_FW_PANIC : 0u));
    }
    if (d->sensor_powered || d->power_up_steps > 0u || d->cis_only || d->ois_fw_required
        || d->ois_fw_loaded || d->eeprom_write_alloc_bytes > 0u) {
        fprintf(stderr,
                "  power: powered=%u pu_steps=%u(%uB,%ums,rc=%d) pd_steps=%u(%uB,%ums,rc=%d) "
                "cam3_bob2=%u cis_only=%u ois_fw_req=%u ois_fw_loaded=%u "
                "ee_rd=%u(wire=%u) ee_wr=%u(wire=%u) "
                "chip_id=0x%04x i2c7=0x%02x interrupted=%u\n",
                (unsigned)d->sensor_powered,
                d->power_up_steps, d->power_up_ioctl_bytes, d->power_up_total_delay_ms, d->power_up_rc,
                d->power_down_steps, d->power_down_ioctl_bytes, d->power_down_total_delay_ms, d->power_down_rc,
                (unsigned)d->cam3_bob2_applied,
                (unsigned)d->cis_only, (unsigned)d->ois_fw_required, (unsigned)d->ois_fw_loaded,
                d->eeprom_read_alloc_bytes, d->eeprom_read_wire_bytes,
                d->eeprom_write_alloc_bytes, d->eeprom_write_wire_bytes,
                d->expected_chip_id, d->i2c_addr_7bit, (unsigned)d->interrupted);
    }
}

/* Guard 3: async-signal-safe stop flag + idempotent atexit session teardown fallback. */
static volatile sig_atomic_t g_probe_stop_sig = 0;
static xrisp_cdi_session_t *g_atexit_active_sess = NULL;
static bool g_atexit_registered = false;

static void probe_signal_handler(int sig)
{
    g_probe_stop_sig = (sig_atomic_t)sig;
}

static void probe_atexit_cleanup(void)
{
    xrisp_cdi_session_t *s = g_atexit_active_sess;
    g_atexit_active_sess = NULL;
    if (s != NULL)
        xrisp_cdi_v4l2_emergency_teardown(s);
}

static void print_probe_step8_json_fields(const xrisp_cdi_probe_diag_t *d,
                                          bool include_sensor_detected)
{
    printf(",\"sensor_powered\":%s,\"cam3_bob2_applied\":%s,"
           "\"power_up_steps\":%u,\"power_down_steps\":%u,"
           "\"power_up_total_delay_ms\":%u,\"power_down_total_delay_ms\":%u,"
           "\"power_up_ioctl_bytes\":%u,\"power_down_ioctl_bytes\":%u,"
           "\"power_up_rc\":%d,\"power_down_rc\":%d,"
           "\"cis_only\":%s,\"ois_fw_required\":%s,\"raw_ois_fw_required\":%s,"
           "\"ois_fw_loaded\":%s,\"ois_fw_wire_bytes\":%u,\"ois_fw_alloc_bytes\":%u,"
           "\"eeprom_raw_bytes\":%u,\"eeprom_read_wire_bytes\":%u,"
           "\"eeprom_read_alloc_bytes\":%u,\"eeprom_write_wire_bytes\":%u,"
           "\"eeprom_write_alloc_bytes\":%u,\"eeprom_bus_type\":\"%s\","
           "\"eeprom_start_addr\":\"0x%04x\",\"expected_chip_id\":\"0x%04x\","
           "\"i2c_addr_7bit\":\"0x%02x\",\"interrupted\":%s",
           d->sensor_powered ? "true" : "false",
           d->cam3_bob2_applied ? "true" : "false",
           d->power_up_steps, d->power_down_steps,
           d->power_up_total_delay_ms, d->power_down_total_delay_ms,
           d->power_up_ioctl_bytes, d->power_down_ioctl_bytes,
           d->power_up_rc, d->power_down_rc,
           d->cis_only ? "true" : "false",
           d->ois_fw_required ? "true" : "false",
           d->raw_ois_fw_required ? "true" : "false",
           d->ois_fw_loaded ? "true" : "false",
           d->ois_fw_wire_bytes, d->ois_fw_alloc_bytes,
           d->eeprom_raw_bytes, d->eeprom_read_wire_bytes,
           d->eeprom_read_alloc_bytes, d->eeprom_write_wire_bytes,
           d->eeprom_write_alloc_bytes,
           (d->eeprom_read_wire_bytes == 0u && d->eeprom_raw_bytes == 0u)
               ? "none"
               : ((d->eeprom_bus_type == XRISP_BUS_TYPE_I3C) ? "i3c" : "i2c"),
           d->eeprom_start_addr,
           d->expected_chip_id, d->i2c_addr_7bit,
           d->interrupted ? "true" : "false");
    if (include_sensor_detected)
        printf(",\"sensor_detected\":%s", d->sensor_detected ? "true" : "false");
}

static void emit_probe_stage_error(bool as_json, const char *mode_name, const char *stage_name,
                                   uint32_t cam_id, int rc, const char *err_code_str,
                                   const char *msg, const xrisp_cdi_probe_diag_t *d,
                                   bool have_mod_cam, uint32_t mod_cam_id)
{
    if (as_json) {
        xrisp_cdi_probe_diag_t ed = *d;
        /* No CBM mapping remains active on preflight / transport-open error. */
        ed.eeprom_read_wire_bytes = 0u;
        ed.eeprom_read_alloc_bytes = 0u;
        ed.eeprom_write_wire_bytes = 0u;
        ed.eeprom_write_alloc_bytes = 0u;
        ed.ois_fw_loaded = 0u;
        ed.ois_fw_size = 0u;
        ed.ois_fw_wire_bytes = 0u;
        ed.ois_fw_alloc_bytes = 0u;
        printf("{\"ok\":false,\"mode\":\"%s\",\"cam_id\":%u,\"stage\":\"%s\","
               "\"err\":%d,\"error\":",
               mode_name, cam_id, stage_name, rc);
        print_json_str(err_code_str);
        printf(",\"message\":");
        print_json_str(msg);
        if (have_mod_cam)
            printf(",\"module_cam_id\":%u", mod_cam_id);
        printf(",\"eeprom_write_bytes\":%u,\"probe_result\":0",
               (unsigned)XRISP_EEPROM_WRITE_ALLOC_BYTES);
        print_probe_step8_json_fields(&ed, true);
        printf("}\n");
    }
    fprintf(stderr, "error: %s: %s (%d)\n", msg, strerror(-rc), rc);
}

static void emit_probe_preflight_error(bool as_json, const char *mode_name, uint32_t cam_id,
                                       int rc, const char *err_code_str, const char *msg,
                                       const xrisp_cdi_probe_diag_t *d,
                                       bool have_mod_cam, uint32_t mod_cam_id)
{
    emit_probe_stage_error(as_json, mode_name, "VALIDATE", cam_id, rc, err_code_str,
                           msg, d, have_mod_cam, mod_cam_id);
}

static int cmd_probe(int argc, char **argv)
{
    const char *unix_path = NULL;
    const char *v4l2_path = NULL;
    const char *sensormod_path = NULL;
    const char *ois_fw_path = NULL;
    const char *fuse_id = NULL;
    const char *edr_dev_path = NULL;
    int fd_arg = -1;
    bool dry_run = false;
    bool mock_mode = false;
    bool have_mock_fault = false;
    cli_mock_fault_t mock_fault = CLI_MOCK_FAULT_NONE;
    bool power_sensor = false;
    bool cam3_bob2_mldo6 = false;
    bool cis_only = false;
    bool require_sensor = false;
    bool diag_mode = false;
    int transport_specs = 0;
    uint32_t cam_id = 0u;
    bool cam_id_set = false;
    uint32_t timeout_ms = 3000u;
    bool as_json = false;
    uint8_t *sm_buf = NULL;
    uint8_t *sm_raw_buf = NULL;
    size_t sm_len = 0u;
    uint8_t *ois_fw_buf = NULL;
    size_t ois_fw_len = 0u;
    uint32_t ois_wire_sz = 0u;
    uint32_t ois_alloc_sz = 0u;
    xrisp_sensormodule_meta_t sm_meta;
    xrisp_power_seq_t pu_seq;
    xrisp_power_seq_t pd_seq;
    bool have_sm_meta = false;
    bool have_power_seqs = false;
    const char *mode_name = "v4l2";
    xrisp_cdi_session_t *sess = NULL;
    xrisp_cdi_stats_t stats;
    xrisp_cdi_probe_diag_t diag;
    const xrisp_sensor_cap_t *cap;
    char rdesc[96];
    int i, rc;

    memset(&diag, 0, sizeof(diag));
    memset(&stats, 0, sizeof(stats));
    memset(&sm_meta, 0, sizeof(sm_meta));
    memset(&pu_seq, 0, sizeof(pu_seq));
    memset(&pd_seq, 0, sizeof(pd_seq));

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--unix") == 0 && i + 1 < argc) {
            unix_path = argv[++i];
            if (unix_path[0] == '\0') {
                fprintf(stderr, "error: empty --unix path\n");
                return 2;
            }
            transport_specs++;
        } else if (strcmp(argv[i], "--v4l2") == 0 && i + 1 < argc) {
            v4l2_path = argv[++i];
            if (v4l2_path[0] == '\0') {
                fprintf(stderr, "error: empty --v4l2 path\n");
                return 2;
            }
            transport_specs++;
        } else if (strcmp(argv[i], "--fd") == 0 && i + 1 < argc) {
            uint32_t v = 0u;
            if (xrisp_parse_u32_strict(argv[++i], 0u, (uint32_t)INT_MAX, false, &v) != 0) {
                fprintf(stderr, "error: invalid --fd\n");
                return 2;
            }
            fd_arg = (int)v;
            transport_specs++;
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = true;
            transport_specs++;
        } else if (strcmp(argv[i], "--mock") == 0) {
            mock_mode = true;
            transport_specs++;
        } else if (strcmp(argv[i], "--mock-fault") == 0 && i + 1 < argc) {
            if (parse_mock_fault(argv[++i], &mock_fault) != 0) {
                fprintf(stderr, "error: invalid --mock-fault (expected none|cis-fail|ois-fail|fw-panic|wdt-hang|timer-hang|timeout)\n");
                return 2;
            }
            have_mock_fault = true;
        } else if ((strcmp(argv[i], "--cam-id") == 0 || strcmp(argv[i], "--cam") == 0) && i + 1 < argc) {
            uint32_t parsed_cam = 0u;
            if (xrisp_parse_u32_strict(argv[++i], 0u, XRISP_ISP_CAM_ID_MAX, false, &parsed_cam) != 0) {
                fprintf(stderr, "error: invalid --cam/--cam-id (ISP firmware CAMERA_NUM=%u allows 0..%u)\n",
                        XRISP_ISP_CAMERA_NUM, XRISP_ISP_CAM_ID_MAX);
                return 2;
            }
            if (cam_id_set && parsed_cam != cam_id) {
                fprintf(stderr, "error: conflicting --cam / --cam-id values (%u vs %u)\n",
                        cam_id, parsed_cam);
                return 2;
            }
            cam_id = parsed_cam;
            cam_id_set = true;
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 10u, 60000u, false, &timeout_ms) != 0) {
                fprintf(stderr, "error: invalid --timeout-ms\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--sensormodule") == 0 && i + 1 < argc) {
            sensormod_path = argv[++i];
            if (sensormod_path[0] == '\0') {
                fprintf(stderr, "error: empty --sensormodule path\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--ois-fw") == 0 && i + 1 < argc) {
            ois_fw_path = argv[++i];
            if (ois_fw_path[0] == '\0') {
                fprintf(stderr, "error: empty --ois-fw path\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--power-sensor") == 0) {
            power_sensor = true;
        } else if (strcmp(argv[i], "--cam3-bob2-mldo6") == 0) {
            cam3_bob2_mldo6 = true;
        } else if (strcmp(argv[i], "--cis-only") == 0) {
            cis_only = true;
        } else if (strcmp(argv[i], "--fuse-id") == 0 && i + 1 < argc) {
            size_t flen, fi;
            fuse_id = argv[++i];
            flen = strlen(fuse_id);
            if (flen == 0u || flen >= XRISP_PPM_PROBE_FUSE_ID_LEN) {
                fprintf(stderr, "error: invalid --fuse-id (1..49 printable ASCII chars)\n");
                return 2;
            }
            for (fi = 0u; fi < flen; ++fi) {
                unsigned char fc = (unsigned char)fuse_id[fi];
                if (fc < 0x20u || fc > 0x7eu) {
                    fprintf(stderr, "error: invalid --fuse-id (non-printable character)\n");
                    return 2;
                }
            }
        } else if (strcmp(argv[i], "--edr-dev") == 0 && i + 1 < argc) {
            edr_dev_path = argv[++i];
            if (edr_dev_path[0] == '\0') {
                fprintf(stderr, "error: empty --edr-dev path\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--require-sensor") == 0) {
            require_sensor = true;
        } else if (strcmp(argv[i], "--diag") == 0) {
            diag_mode = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            as_json = true;
        } else {
            fprintf(stderr, "error: invalid or incomplete option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (transport_specs != 1) {
        fprintf(stderr, "error: specify exactly one of --unix, --v4l2, --fd, --dry-run, or --mock\n");
        return 2;
    }
    if (have_mock_fault && !mock_mode) {
        fprintf(stderr, "error: --mock-fault requires --mock\n");
        return 2;
    }
    if (power_sensor) {
        if (!sensormod_path) {
            fprintf(stderr, "error: --power-sensor requires --sensormodule <path>\n");
            return 2;
        }
        if (!v4l2_path && !dry_run) {
            fprintf(stderr, "error: --power-sensor requires --v4l2 <dev> or --dry-run\n");
            return 2;
        }
        if (timeout_ms > XRISP_SENSOR_POWER_MAX_TIMEOUT_MS) {
            fprintf(stderr, "error: --timeout-ms must be <= %u when --power-sensor is enabled\n",
                    (unsigned)XRISP_SENSOR_POWER_MAX_TIMEOUT_MS);
            return 2;
        }
    }
    if (cis_only && !sensormod_path) {
        fprintf(stderr, "error: --cis-only requires --sensormodule <path>\n");
        return 2;
    }
    if (ois_fw_path && !sensormod_path) {
        fprintf(stderr, "error: --ois-fw requires --sensormodule <path>\n");
        return 2;
    }
    if (cis_only && ois_fw_path) {
        fprintf(stderr, "error: --cis-only and --ois-fw are mutually exclusive\n");
        return 2;
    }
    if (cam3_bob2_mldo6) {
        if (!power_sensor || !sensormod_path) {
            fprintf(stderr, "error: --cam3-bob2-mldo6 requires --power-sensor and --sensormodule <path>\n");
            return 2;
        }
        if (cam_id != 3u) {
            fprintf(stderr, "error: --cam3-bob2-mldo6 is valid only for --cam-id 3 (sunny_ov32b_front)\n");
            return 2;
        }
    }

    if (dry_run)
        mode_name = "dry_run";
    else if (mock_mode)
        mode_name = "mock";
    else if (v4l2_path)
        mode_name = "v4l2";
    else if (unix_path)
        mode_name = "unix";
    else
        mode_name = "fd";

    diag.cam_id = (uint8_t)cam_id;
    diag.cis_only = cis_only ? 1u : 0u;

    if (ois_fw_path) {
        rc = read_file_bounded(ois_fw_path, XRISP_OIS_FW_MAX_BYTES, &ois_fw_buf, &ois_fw_len);
        if (rc != 0) {
            emit_probe_preflight_error(as_json, mode_name, cam_id, rc, "ois_fw_load_failed",
                                       "read --ois-fw failed (must exist, non-empty, <= 1 MiB)",
                                       &diag, false, 0u);
            return 1;
        }
        diag.ois_fw_loaded = 1u;
        diag.ois_fw_size = (uint32_t)ois_fw_len;
    }

    if (sensormod_path) {
        rc = read_file_bounded(sensormod_path, (size_t)XRISP_CBM_REGION_64MB_SIZE - 4096u,
                               &sm_raw_buf, &sm_len);
        if (rc != 0) {
            emit_probe_preflight_error(as_json, mode_name, cam_id, rc, "sensormodule_read_failed",
                                       "read --sensormodule failed", &diag, false, 0u);
            free(ois_fw_buf);
            return 1;
        }
        if (cis_only) {
            xrisp_sensormodule_hdr_t raw_hdr;
            if (xrisp_sensormodule_parse_hdr(sm_raw_buf, sm_len, &raw_hdr) == 0) {
                size_t s3_off = (size_t)raw_hdr.slot_offsets[XRISP_SMSLOT_OIS];
                if (s3_off != 0u && s3_off <= sm_len
                    && sm_len - s3_off >= (size_t)XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF + 4u
                    && xrisp_get_le32(sm_raw_buf + s3_off + XRISP_SENSORMOD_S3_OIS_MODE_OFF) != 1u
                    && xrisp_get_le32(sm_raw_buf + s3_off + XRISP_SENSORMOD_S3_OIS_FW_FLAG_OFF) != 0u) {
                    diag.raw_ois_fw_required = 1u;
                }
            }
            /* Always operate on a RAM copy for --cis-only; disk file is never opened writable. */
            sm_buf = (uint8_t *)malloc(sm_len);
            if (!sm_buf) {
                emit_probe_preflight_error(as_json, mode_name, cam_id, -ENOMEM, "oom",
                                           "allocate sensormodule RAM copy failed", &diag, false, 0u);
                free(sm_raw_buf);
                free(ois_fw_buf);
                return 1;
            }
            memcpy(sm_buf, sm_raw_buf, sm_len);
            rc = xrisp_sensormodule_apply_cis_only(sm_buf, sm_len);
            if (rc != 0) {
                emit_probe_preflight_error(as_json, mode_name, cam_id, rc, "cis_only_gate_failed",
                                           "sensormodule --cis-only RAM header gate failed",
                                           &diag, false, 0u);
                free(sm_buf);
                free(sm_raw_buf);
                free(ois_fw_buf);
                return 1;
            }
        } else {
            sm_buf = sm_raw_buf;
            sm_raw_buf = NULL;
        }

        rc = xrisp_sensormodule_validate_probe_buf(sm_buf, sm_len);
        if (rc != 0) {
            emit_probe_preflight_error(as_json, mode_name, cam_id, rc, "sensormodule_invalid",
                                       "sensormodule failed R82 safety validation",
                                       &diag, false, 0u);
            free(sm_buf);
            free(sm_raw_buf);
            free(ois_fw_buf);
            return 1;
        }
        rc = xrisp_sensormodule_parse_meta(sm_buf, sm_len, &sm_meta);
        if (rc != 0) {
            emit_probe_preflight_error(as_json, mode_name, cam_id, rc,
                                       (rc == -EOVERFLOW) ? "eeprom_size_overflow"
                                                          : "sensormodule_meta_invalid",
                                       (rc == -EOVERFLOW)
                                           ? "EEPROM align64 wire_read_size overflows DW I3C uint16_t (< 65536) or 16-bit address space"
                                           : "sensormodule metadata/EEPROM/OIS bounds check failed",
                                       &diag, false, 0u);
            free(sm_buf);
            free(sm_raw_buf);
            free(ois_fw_buf);
            return 1;
        }
        have_sm_meta = true;
        diag.expected_chip_id = sm_meta.expected_chip_id;
        diag.chip_id_reg = sm_meta.chip_id_reg;
        diag.i2c_addr_7bit = sm_meta.i2c_addr_7bit;
        diag.ois_fw_required = sm_meta.ois_fw_required;
        if (!cis_only)
            diag.raw_ois_fw_required = sm_meta.ois_fw_required;
        diag.eeprom_raw_bytes = sm_meta.eeprom_raw_bytes;
        diag.eeprom_read_wire_bytes = sm_meta.eeprom_read_wire_bytes;
        diag.eeprom_read_alloc_bytes = sm_meta.eeprom_read_alloc_bytes;
        diag.eeprom_write_wire_bytes = sm_meta.eeprom_write_wire_bytes;
        diag.eeprom_write_alloc_bytes = sm_meta.eeprom_write_alloc_bytes;
        diag.eeprom_bus_type = sm_meta.eeprom_bus_type;
        diag.eeprom_start_addr = sm_meta.eeprom_start_addr;

        if (sm_meta.cam_id != cam_id) {
            emit_probe_preflight_error(as_json, mode_name, cam_id, -EINVAL, "cam_id_mismatch",
                                       "sensormodule slot[5]+0x0c module.cam_id disagrees with --cam-id",
                                       &diag, true, sm_meta.cam_id);
            free(sm_buf);
            free(sm_raw_buf);
            free(ois_fw_buf);
            return 1;
        }

        if (power_sensor) {
            rc = xrisp_sensormodule_parse_power_seqs(sm_buf, sm_len, (uint8_t)cam_id,
                                                     &pu_seq, &pd_seq);
            if (rc != 0) {
                emit_probe_preflight_error(as_json, mode_name, cam_id, rc, "power_seq_invalid",
                                           "sensormodule powerUp/powerDown sequence failed safety whitelist",
                                           &diag, true, sm_meta.cam_id);
                free(sm_buf);
                free(sm_raw_buf);
                free(ois_fw_buf);
                return 1;
            }
            if (cam3_bob2_mldo6) {
                rc = xrisp_power_seq_apply_cam3_bob2((uint8_t)cam_id,
                                                     sm_raw_buf ? sm_raw_buf : sm_buf,
                                                     sm_len, &pu_seq, &pd_seq);
                if (rc != 0) {
                    emit_probe_preflight_error(as_json, mode_name, cam_id, rc, "power_seq_invalid",
                                               "cam 3 symmetric BOB2(mldo6) power sequence wrap failed",
                                               &diag, true, sm_meta.cam_id);
                    free(sm_buf);
                    free(sm_raw_buf);
                    free(ois_fw_buf);
                    return 1;
                }
                diag.cam3_bob2_applied = 1u;
            }
            have_power_seqs = true;
            diag.power_up_steps = pu_seq.count;
            diag.power_down_steps = pd_seq.count;
            diag.power_up_total_delay_ms = pu_seq.total_delay_ms;
            diag.power_down_total_delay_ms = pd_seq.total_delay_ms;
            diag.power_up_ioctl_bytes = pu_seq.ioctl_bytes;
            diag.power_down_ioctl_bytes = pd_seq.ioctl_bytes;
        }

        if (!cis_only && sm_meta.ois_fw_required != 0u && !ois_fw_buf) {
            emit_probe_preflight_error(as_json, mode_name, cam_id, -ENOENT, "ois_fw_required",
                                       "sensormodule requires OIS firmware (pass --ois-fw <path> or --cis-only)",
                                       &diag, true, sm_meta.cam_id);
            free(sm_buf);
            free(sm_raw_buf);
            free(ois_fw_buf);
            return 1;
        }
        if (ois_fw_buf != NULL && ois_fw_len > 0u) {
            rc = xrisp_ois_fw_calc_sizes(ois_fw_len, &sm_meta, &ois_wire_sz, &ois_alloc_sz);
            if (rc != 0) {
                bool is_sz = (rc == -EBADMSG || rc == -EFBIG);
                const char *sz_msg = (sm_meta.ois_expected_fw_bytes == XRISP_OIS_S10_FW_BYTES)
                                         ? "--ois-fw size mismatch (s10_wide_ois requires exact 61440 B headerless .prog)"
                                         : "--ois-fw size mismatch (sem1217s requires exact 49152 B headerless .prog)";
                emit_probe_preflight_error(as_json, mode_name, cam_id, rc,
                                           is_sz ? "ois_fw_size_mismatch"
                                                 : "ois_fw_not_applicable",
                                           is_sz ? sz_msg
                                                 : "--ois-fw supplied for sensormodule without R82 OIS FW download (slot[3]+572 == 0)",
                                           &diag, true, sm_meta.cam_id);
                free(sm_buf);
                free(sm_raw_buf);
                free(ois_fw_buf);
                return 1;
            }
            diag.ois_fw_wire_bytes = ois_wire_sz;
            diag.ois_fw_alloc_bytes = ois_alloc_sz;
        }

        rc = xrisp_sensormodule_probe_region_bytes(sm_len, &sm_meta, ois_fw_len, NULL);
        if (rc != 0) {
            emit_probe_preflight_error(as_json, mode_name, cam_id, rc, "probe_region_overflow",
                                       "combined sensormodule + EEPROM + OIS FW exceeds 46 MiB MPU region",
                                       &diag, true, sm_meta.cam_id);
            free(sm_buf);
            free(sm_raw_buf);
            free(ois_fw_buf);
            return 1;
        }
    }

    /* Mode 1: --dry-run (pure offline 99B OS4 ISP_PROBE + sensormodule validation, zero device open). */
    if (dry_run) {
        xrisp_ppm_probe_cfg_t pcfg;
        xrisp_ppm_probe_cfg_t parsed;
        xrisp_ppm_ap_msg_t msg;
        uint8_t wire[XRISP_PPM_AP_WIRE_SIZE];
        size_t wlen = 0u;
        uint32_t wire_crc;
        bool cleanroom_used = (sm_buf == NULL);

        if (!sm_buf) {
            sm_buf = (uint8_t *)malloc(XRISP_SENSORMOD_CLEANROOM_SIZE);
            if (!sm_buf)
                return 1;
            rc = xrisp_sensormodule_build_cleanroom_probe((uint8_t)cam_id, sm_buf,
                                                          XRISP_SENSORMOD_CLEANROOM_SIZE, &sm_len);
            if (rc == 0)
                rc = xrisp_sensormodule_validate_probe_buf(sm_buf, sm_len);
            if (rc != 0) {
                fprintf(stderr, "error: independent sensormodule self-check failed: %s (%d)\n",
                        strerror(-rc), rc);
                free(sm_buf);
                free(sm_raw_buf);
                free(ois_fw_buf);
                return 1;
            }
            if (xrisp_sensormodule_parse_meta(sm_buf, sm_len, &sm_meta) == 0) {
                have_sm_meta = true;
                diag.expected_chip_id = sm_meta.expected_chip_id;
                diag.chip_id_reg = sm_meta.chip_id_reg;
                diag.i2c_addr_7bit = sm_meta.i2c_addr_7bit;
            }
        }
        memset(&pcfg, 0, sizeof(pcfg));
        pcfg.cam_id = (uint8_t)cam_id;
        if (fuse_id)
            memcpy(pcfg.fuse_id, fuse_id, strlen(fuse_id));
        pcfg.sensor_bin_addr = DEFAULT_META_IOVA;
        pcfg.sensor_bin_size = (uint32_t)sm_len;
        if (have_sm_meta && sm_meta.has_eeprom != 0u) {
            uint64_t next_iova = DEFAULT_META_IOVA + (((uint64_t)sm_len + 4095ULL) & ~4095ULL);
            pcfg.eeprom_read_addr = next_iova;
            pcfg.eeprom_read_size = sm_meta.eeprom_read_wire_bytes;
            next_iova += (uint64_t)sm_meta.eeprom_read_alloc_bytes;
            pcfg.eeprom_write_addr = next_iova;
            pcfg.eeprom_write_size = sm_meta.eeprom_write_wire_bytes;
            next_iova += (uint64_t)sm_meta.eeprom_write_alloc_bytes;
            if (ois_fw_buf != NULL && ois_fw_len > 0u) {
                pcfg.ois_fw_addr = next_iova;
                pcfg.ois_fw_size = ois_wire_sz;
            }
        } else if (ois_fw_buf != NULL && ois_fw_len > 0u) {
            pcfg.ois_fw_addr = DEFAULT_META_IOVA + (((uint64_t)sm_len + 4095ULL) & ~4095ULL);
            pcfg.ois_fw_size = ois_wire_sz;
        }
        if (have_sm_meta && sm_meta.has_eeprom != 0u) {
            rc = xrisp_ppm_build_probe_ex(1u, &pcfg, sm_meta.eeprom_bus_type,
                                          sm_meta.eeprom_start_addr, &msg);
        } else {
            rc = xrisp_ppm_build_probe(1u, &pcfg, &msg);
        }
        if (rc == 0)
            rc = xrisp_ppm_encode_ap(&msg, XRISP_PPM_WIRE_FIXED, wire, sizeof(wire), &wlen);
        if (rc == 0)
            rc = xrisp_ppm_parse_probe(&msg, &parsed);
        if (rc == 0
            && (parsed.eeprom_read_size != pcfg.eeprom_read_size
                || parsed.eeprom_write_size != pcfg.eeprom_write_size
                || parsed.ois_fw_size != pcfg.ois_fw_size)) {
            rc = -EPROTO;
        }
        if (rc != 0) {
            emit_probe_preflight_error(as_json, mode_name, cam_id, rc, "probe_build_failed",
                                       "dry-run 99B ISP_PROBE build/verify failed",
                                       &diag, have_sm_meta, have_sm_meta ? sm_meta.cam_id : 0u);
            free(sm_buf);
            free(sm_raw_buf);
            free(ois_fw_buf);
            return 1;
        }
        wire_crc = xrisp_crc32(wire, wlen);
        cap = xrisp_sensor_get_cap((uint8_t)cam_id);
        if (as_json) {
            printf("{\"ok\":true,\"mode\":\"dry_run\",\"cam_id\":%u,\"sensor\":\"%s\","
                   "\"wire_bytes\":%zu,\"probe_param_bytes\":%u,\"uses_rpmsg\":%s,"
                   "\"sensor_bin_iova\":\"0x%llx\",\"sensor_bin_size\":%u,"
                   "\"cleanroom_sensormodule\":%s,\"fuse_id\":",
                   cam_id, cap ? cap->sensor_name : "unknown", wlen,
                   (unsigned)XRISP_PPM_PROBE_PARAM_SIZE,
                   xrisp_ppm_uses_mailbox(wlen) ? "false" : "true",
                   (unsigned long long)parsed.sensor_bin_addr, parsed.sensor_bin_size,
                   cleanroom_used ? "true" : "false");
            print_json_str(parsed.fuse_id);
            printf(",\"wire_crc32\":\"0x%08x\",\"power_sensor_requested\":%s,"
                   "\"module_cam_id\":%u,\"eeprom_write_bytes\":%u,"
                   "\"ram_slot1_eeprom_off\":%u,\"ram_slot3_ois_off\":%u,\"probe_result\":0",
                   wire_crc, power_sensor ? "true" : "false",
                   have_sm_meta ? sm_meta.cam_id : cam_id,
                   (unsigned)XRISP_EEPROM_WRITE_ALLOC_BYTES,
                   (unsigned)xrisp_get_le32(sm_buf + 0x30u + XRISP_SMSLOT_EEPROM * 4u),
                   (unsigned)xrisp_get_le32(sm_buf + 0x30u + XRISP_SMSLOT_OIS * 4u));
            print_probe_step8_json_fields(&diag, true);
            printf("}\n");
        } else {
            printf("PROBE DRY-RUN OK cam_id=%u sensor=%s wire=%zuB(99B_OS4) sm=%uB(%s) fuse=%s crc32=0x%08x",
                   cam_id, cap ? cap->sensor_name : "unknown", wlen, parsed.sensor_bin_size,
                   cleanroom_used ? "cleanroom_no_i2c" : "external",
                   parsed.fuse_id, wire_crc);
            if (have_power_seqs) {
                printf(" pu=%u(%uB,%ums) pd=%u(%uB,%ums) cam3_bob2=%u cis_only=%u ois_fw_req=%u"
                       " ee_rd=%u(wire=%u) ee_wr=%u(wire=%u) chip=0x%04x i2c7=0x%02x",
                       pu_seq.count, pu_seq.ioctl_bytes, pu_seq.total_delay_ms,
                       pd_seq.count, pd_seq.ioctl_bytes, pd_seq.total_delay_ms,
                       (unsigned)diag.cam3_bob2_applied,
                       cis_only ? 1u : 0u, (unsigned)diag.ois_fw_required,
                       diag.eeprom_read_alloc_bytes, diag.eeprom_read_wire_bytes,
                       diag.eeprom_write_alloc_bytes, diag.eeprom_write_wire_bytes,
                       diag.expected_chip_id, diag.i2c_addr_7bit);
            }
            putchar('\n');
        }
        free(sm_buf);
        free(sm_raw_buf);
        free(ois_fw_buf);
        return 0;
    }

    /* Mode 2: --mock (in-process firmware-accurate Step 6->7 loopback diagnostic simulator). */
    if (mock_mode) {
        static const xrisp_cdi_transport_ops_t k_mock_ops = {
            .send_ppm      = cli_mock_send_ppm,
            .recv_ppm      = cli_mock_recv_ppm,
            .upload_bypass = NULL,
            .fetch_raw     = NULL,
            .close_fn      = NULL
        };
        cli_mock_fw_ctx_t mctx;
        xrisp_cdi_probe_opts_t popts;
        bool cleanroom_used = (sm_buf == NULL);

        if (!sm_buf) {
            sm_buf = (uint8_t *)malloc(XRISP_SENSORMOD_CLEANROOM_SIZE);
            if (!sm_buf)
                return 1;
            rc = xrisp_sensormodule_build_cleanroom_probe((uint8_t)cam_id, sm_buf,
                                                          XRISP_SENSORMOD_CLEANROOM_SIZE, &sm_len);
            if (rc != 0) {
                free(sm_buf);
                return 1;
            }
        }
        memset(&mctx, 0, sizeof(mctx));
        mctx.sm_work = (uint8_t *)malloc(sm_len);
        if (!mctx.sm_work) {
            free(sm_buf);
            free(sm_raw_buf);
            free(ois_fw_buf);
            return 1;
        }
        memcpy(mctx.sm_work, sm_buf, sm_len);
        mctx.sm_len = sm_len;
        mctx.sm_iova = DEFAULT_META_IOVA;
        mctx.fault = mock_fault;

        rc = xrisp_cdi_open_custom(&k_mock_ops, &mctx, timeout_ms, XRISP_PPM_WIRE_FIXED, &sess);
        if (rc != 0) {
            free(mctx.sm_work);
            free(sm_buf);
            free(sm_raw_buf);
            free(ois_fw_buf);
            fprintf(stderr, "error: mock session init failed: %s (%d)\n", strerror(-rc), rc);
            return 1;
        }
        memset(&popts, 0, sizeof(popts));
        popts.cam_id = (uint8_t)cam_id;
        popts.allow_cleanroom_cis_fail = (cleanroom_used && !require_sensor) ? 1u : 0u;
        popts.enable_edr_diag = (edr_dev_path != NULL) ? 1u : 0u;
        popts.fuse_id = fuse_id;
        popts.edr_dev_path = edr_dev_path;
        popts.explicit_sensor_bin_iova = mctx.sm_iova;
        popts.explicit_sensor_bin_size = (uint32_t)mctx.sm_len;
        if (!cleanroom_used) {
            popts.sensormodule_buf = sm_raw_buf ? sm_raw_buf : sm_buf;
            popts.sensormodule_len = sm_len;
            popts.cis_only = cis_only ? 1u : 0u;
            popts.ois_fw_buf = ois_fw_buf;
            popts.ois_fw_len = ois_fw_len;
        }

        rc = xrisp_cdi_probe_ex(sess, &popts, &diag);
        if (cleanroom_used && xrisp_sensormodule_parse_meta(sm_buf, sm_len, &sm_meta) == 0) {
            diag.expected_chip_id = sm_meta.expected_chip_id;
            diag.chip_id_reg = sm_meta.chip_id_reg;
            diag.i2c_addr_7bit = sm_meta.i2c_addr_7bit;
        }
        if (mctx.sim_edr_valid && !diag.edr_captured) {
            diag.edr_captured = 1u;
            diag.edr_event = mctx.sim_edr;
            diag.edr_modid = xrisp_edr_type_to_modid(mctx.sim_edr.type, mctx.sim_edr.sub_type);
        }
        diag.iova_region_id = 2u;
        diag.isp_ts_ns = 1000000000ULL;
        (void)xrisp_cdi_get_stats(sess, &stats);
        xrisp_cdi_destroy(sess);
        free(mctx.sm_work);
        free(sm_buf);
        free(sm_raw_buf);
        free(ois_fw_buf);

        (void)xrisp_ppm_format_probe_result(diag.probe_result_mask, rdesc, sizeof(rdesc));
        cap = xrisp_sensor_get_cap((uint8_t)cam_id);
        if (rc != 0) {
            if (as_json) {
                printf("{\"ok\":false,\"mode\":\"mock\",\"cam_id\":%u,\"stage\":\"%s\","
                       "\"err\":%d,\"rsp_received\":%s,\"probe_result\":%u,"
                       "\"probe_result_desc\":\"%s\",\"edr_captured\":%s,"
                       "\"edr_type\":%u,\"edr_type_name\":\"%s\",\"edr_sub_type\":%u,"
                       "\"edr_modid\":\"0x%08x\",\"edr_modid_name\":\"%s\",\"edr_logpath\":",
                       cam_id, xrisp_probe_stage_name(diag.stage), rc,
                       diag.rsp_received ? "true" : "false",
                       diag.probe_result_mask, rdesc,
                       diag.edr_captured ? "true" : "false",
                       (unsigned)diag.edr_event.type,
                       diag.edr_captured ? xrisp_edr_type_name(diag.edr_event.type) : "NONE",
                       (unsigned)diag.edr_event.sub_type,
                       diag.edr_modid, xrisp_edr_modid_name(diag.edr_modid));
                print_json_str(diag.edr_captured ? diag.edr_event.logpath : "");
                printf(",\"hint\":");
                print_json_str(xrisp_edr_diag_hint(diag.edr_modid));
                print_probe_step8_json_fields(&diag, true);
                printf("}\n");
            } else {
                fprintf(stderr, "error: MOCK ISP_PROBE failed at %s: %s (%d)\n",
                        xrisp_probe_stage_name(diag.stage), strerror(-rc), rc);
                print_probe_diag_text(&diag);
            }
            return 1;
        }
        if (as_json) {
            printf("{\"ok\":true,\"mode\":\"mock\",\"cam_id\":%u,\"sensor\":\"%s\","
                   "\"role\":\"%s\",\"ipc_handshake_ok\":true,\"sensor_detected\":%s,"
                   "\"probe_result\":%u,\"probe_result_desc\":\"%s\","
                   "\"used_99b_os4_payload\":%s,\"cleanroom_sensormodule\":%s,"
                   "\"iova_region_id\":%u,\"sensor_bin_iova\":\"0x%llx\","
                   "\"sensor_bin_size\":%u,\"tx_msgs\":%llu,\"rx_msgs\":%llu",
                   cam_id, cap ? cap->sensor_name : "unknown", cap ? cap->role : "unknown",
                   diag.sensor_detected ? "true" : "false",
                   diag.probe_result_mask, rdesc,
                   diag.used_99b_os4_payload ? "true" : "false",
                   diag.used_cleanroom_sensormodule ? "true" : "false",
                   diag.iova_region_id, (unsigned long long)diag.sensor_bin_iova,
                   diag.sensor_bin_size,
                   (unsigned long long)stats.tx_msgs, (unsigned long long)stats.rx_msgs);
            print_probe_step8_json_fields(&diag, false);
            printf("}\n");
        } else {
            printf("PROBE MOCK OK cam_id=%u sensor=%s probe_result=0x%x(%s) sensor_detected=%u 99b_os4=%u\n",
                   cam_id, cap ? cap->sensor_name : "unknown", diag.probe_result_mask, rdesc,
                   (unsigned)diag.sensor_detected, (unsigned)diag.used_99b_os4_payload);
            if (diag_mode)
                print_probe_diag_text(&diag);
        }
        return 0;
    }

    /* Mode 3: Real V4L2 or virtual unix/fd transport. */
    {
        struct sigaction sa_new, old_int, old_term, old_hup;
        bool sig_installed = false;

        if (v4l2_path != NULL) {
            g_probe_stop_sig = 0;
            memset(&sa_new, 0, sizeof(sa_new));
            sa_new.sa_handler = probe_signal_handler;
            sigemptyset(&sa_new.sa_mask);
            sa_new.sa_flags = 0; /* Do NOT set SA_RESTART so poll() wakes immediately on signal. */
            (void)sigaction(SIGINT, &sa_new, &old_int);
            (void)sigaction(SIGTERM, &sa_new, &old_term);
            (void)sigaction(SIGHUP, &sa_new, &old_hup);
            sig_installed = true;
            if (!g_atexit_registered) {
                (void)atexit(probe_atexit_cleanup);
                g_atexit_registered = true;
            }
        }

        rc = open_transport(unix_path, v4l2_path, fd_arg, timeout_ms, &sess);
        if (rc != 0) {
            if (sig_installed) {
                (void)sigaction(SIGINT, &old_int, NULL);
                (void)sigaction(SIGTERM, &old_term, NULL);
                (void)sigaction(SIGHUP, &old_hup, NULL);
            }
            free(sm_buf);
            free(sm_raw_buf);
            free(ois_fw_buf);
            emit_probe_stage_error(as_json, mode_name, "OPEN_TRANSPORT", cam_id, rc,
                                   "open_transport_failed", "open transport failed",
                                   &diag, have_sm_meta, sm_meta.cam_id);
            return 1;
        }
        if (sig_installed)
            g_atexit_active_sess = sess;

        if (v4l2_path != NULL || sm_buf != NULL || fuse_id != NULL || edr_dev_path != NULL || diag_mode) {
            xrisp_cdi_probe_opts_t popts;
            memset(&popts, 0, sizeof(popts));
            popts.cam_id = (uint8_t)cam_id;
            popts.allow_cleanroom_cis_fail = (v4l2_path != NULL && sm_buf == NULL && !require_sensor) ? 1u : 0u;
            popts.enable_edr_diag = (v4l2_path != NULL || edr_dev_path != NULL) ? 1u : 0u;
            popts.power_sensor = power_sensor ? 1u : 0u;
            popts.cam3_bob2_mldo6 = cam3_bob2_mldo6 ? 1u : 0u;
            popts.cis_only = cis_only ? 1u : 0u;
            popts.fuse_id = fuse_id;
            popts.sensormodule_buf = sm_raw_buf ? sm_raw_buf : sm_buf;
            popts.sensormodule_len = sm_len;
            popts.ois_fw_buf = ois_fw_buf;
            popts.ois_fw_len = ois_fw_len;
            popts.edr_dev_path = edr_dev_path;
            popts.abort_flag = sig_installed ? &g_probe_stop_sig : NULL;
            rc = xrisp_cdi_probe_ex(sess, &popts, &diag);
        } else {
            rc = xrisp_cdi_probe(sess, (uint8_t)cam_id);
            diag.cam_id = (uint8_t)cam_id;
            diag.stage = (rc == 0) ? XRISP_PROBE_STAGE_DONE : XRISP_PROBE_STAGE_WAIT_RSP;
            diag.rsp_received = (rc == 0) ? 1u : 0u;
            diag.sensor_detected = (rc == 0) ? 1u : 0u;
            diag.rsp_opcode = (rc == 0) ? XRISP_RSP_PROBE : 0u;
            diag.err_code = rc;
        }
        int pd_rc = 0;
        int td_rc;
        (void)xrisp_cdi_get_stats(sess, &stats);
        td_rc = xrisp_cdi_destroy_ex(sess, &pd_rc);
        g_atexit_active_sess = NULL;
        if (sig_installed) {
            (void)sigaction(SIGINT, &old_int, NULL);
            (void)sigaction(SIGTERM, &old_term, NULL);
            (void)sigaction(SIGHUP, &old_hup, NULL);
        }
        if (rc == 0 && (pd_rc != 0 || td_rc != 0)) {
            int eff_pd = (pd_rc != 0) ? pd_rc : td_rc;
            rc = eff_pd;
            diag.err_code = eff_pd;
            fprintf(stderr, "error: ISP_PROBE succeeded but hardware power-down teardown failed: %s (%d)\n",
                    strerror(-eff_pd), eff_pd);
        } else if (rc != 0 && pd_rc != 0) {
            fprintf(stderr, "error: hardware power-down teardown also failed: %s (%d)\n",
                    strerror(-pd_rc), pd_rc);
        }
    }
    free(sm_buf);
    free(sm_raw_buf);
    free(ois_fw_buf);

    (void)xrisp_ppm_format_probe_result(diag.probe_result_mask, rdesc, sizeof(rdesc));
    if (rc != 0) {
        if (as_json) {
            printf("{\"ok\":false,\"cam_id\":%u,\"stage\":\"%s\",\"err\":%d,"
                   "\"rsp_received\":%s,\"probe_result\":%u,\"probe_result_desc\":\"%s\","
                   "\"wdt_event_received\":%s,\"edr_captured\":%s,"
                   "\"edr_type\":%u,\"edr_type_name\":\"%s\",\"edr_sub_type\":%u,"
                   "\"edr_modid\":\"0x%08x\",\"edr_modid_name\":\"%s\",\"edr_logpath\":",
                   cam_id, xrisp_probe_stage_name(diag.stage), rc,
                   diag.rsp_received ? "true" : "false",
                   diag.probe_result_mask, rdesc,
                   diag.wdt_event_received ? "true" : "false",
                   diag.edr_captured ? "true" : "false",
                   (unsigned)diag.edr_event.type,
                   diag.edr_captured ? xrisp_edr_type_name(diag.edr_event.type) : "NONE",
                   (unsigned)diag.edr_event.sub_type,
                   diag.edr_modid, xrisp_edr_modid_name(diag.edr_modid));
            print_json_str(diag.edr_captured ? diag.edr_event.logpath : "");
            printf(",\"hint\":");
            print_json_str(xrisp_edr_diag_hint(
                diag.edr_captured ? diag.edr_modid
                                  : (diag.wdt_event_received ? XRISP_MODID_ISP_FW_PANIC : 0u)));
            print_probe_step8_json_fields(&diag, true);
            printf("}\n");
        }
        fprintf(stderr, "error: ISP_PROBE failed at %s: %s (%d)\n",
                xrisp_probe_stage_name(diag.stage), strerror(-rc), rc);
        if (diag_mode || v4l2_path != NULL || diag.edr_captured || diag.wdt_event_received)
            print_probe_diag_text(&diag);
        return 1;
    }

    cap = xrisp_sensor_get_cap((uint8_t)cam_id);
    if (as_json) {
        printf("{\"ok\":true,\"cam_id\":%u,\"sensor\":\"%s\",\"role\":\"%s\","
               "\"max_raw_bits\":%u,\"supports_raw14\":%s,"
               "\"ipc_handshake_ok\":true,\"sensor_detected\":%s,"
               "\"probe_result\":%u,\"probe_result_desc\":\"%s\","
               "\"used_99b_os4_payload\":%s,\"cleanroom_sensormodule\":%s,"
               "\"iova_region_id\":%u,\"sensor_bin_iova\":\"0x%llx\","
               "\"sensor_bin_size\":%u,\"isp_ts_ns\":%llu,\"elapsed_ms\":%llu,"
               "\"tx_msgs\":%llu,\"rx_msgs\":%llu,\"rx_notifies\":%llu",
               cam_id,
               cap ? cap->sensor_name : "unknown",
               cap ? cap->role : "unknown",
               cap ? (unsigned)cap->max_raw_bits : 0u,
               (cap && cap->supports_raw14) ? "true" : "false",
               diag.sensor_detected ? "true" : "false",
               diag.probe_result_mask, rdesc,
               diag.used_99b_os4_payload ? "true" : "false",
               diag.used_cleanroom_sensormodule ? "true" : "false",
               diag.iova_region_id,
               (unsigned long long)diag.sensor_bin_iova,
               diag.sensor_bin_size,
               (unsigned long long)diag.isp_ts_ns,
               (unsigned long long)diag.elapsed_ms,
               (unsigned long long)stats.tx_msgs,
               (unsigned long long)stats.rx_msgs,
               (unsigned long long)stats.rx_notifies);
        print_probe_step8_json_fields(&diag, false);
        printf("}\n");
    } else {
        printf("PROBE OK cam_id=%u sensor=%s role=%s max_raw_bits=%u probe_result=0x%x(%s) sensor_detected=%u\n",
               cam_id,
               cap ? cap->sensor_name : "unknown",
               cap ? cap->role : "unknown",
               cap ? (unsigned)cap->max_raw_bits : 0u,
               diag.probe_result_mask, rdesc,
               (unsigned)diag.sensor_detected);
        if (diag_mode)
            print_probe_diag_text(&diag);
    }
    return 0;
}

static int cmd_capture(int argc, char **argv)
{
    const char *unix_path = NULL;
    const char *v4l2_path = NULL;
    const char *out_raw16 = NULL;
    const char *out_pgm = NULL;
    const char *out_dng = NULL;
    int fd_arg = -1;
    int transport_specs = 0;
    uint32_t cam_id = 0u;
    uint32_t pipe_id = 0u;
    uint32_t width = 0u;
    uint32_t height = 0u;
    uint32_t bits = 14u;
    bool have_bits = false;
    uint32_t stride = 0u;
    uint32_t black_level = 0u;
    bool have_black = false;
    uint64_t exposure_ns = 10000000ULL;
    uint32_t iso = 100u;
    uint32_t bypass_mask = XRISP_BYPASS_ALL;
    uint32_t frames = 1u;
    uint32_t timeout_ms = 3000u;
    uint64_t meta_iova = DEFAULT_META_IOVA;
    uint64_t raw_iova = DEFAULT_RAW_IOVA;
    uint32_t fast_msg_type = 0u;
    bool send_fast = false;
    bool allow_non_raw14 = false;
    bool as_json = false;
    xrisp_bayer_order_t bayer = XRISP_BAYER_RGGB;
    xrisp_bypass_cfg_t bcfg;
    xrisp_cdi_session_t *sess = NULL;
    xrisp_cdi_stats_t stats;
    uint8_t *raw_buf = NULL;
    uint16_t *pix_buf = NULL;
    size_t min_stride = 0u;
    size_t use_stride = 0u;
    size_t raw_cap = 0u;
    size_t pix_count = 0u;
    uint64_t last_shutter_ts = 0u;
    uint32_t f;
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--unix") == 0 && i + 1 < argc) {
            unix_path = argv[++i];
            if (unix_path[0] == '\0') {
                fprintf(stderr, "error: empty --unix path\n");
                return 2;
            }
            transport_specs++;
        } else if (strcmp(argv[i], "--v4l2") == 0 && i + 1 < argc) {
            v4l2_path = argv[++i];
            if (v4l2_path[0] == '\0') {
                fprintf(stderr, "error: empty --v4l2 path\n");
                return 2;
            }
            transport_specs++;
        } else if (strcmp(argv[i], "--fd") == 0 && i + 1 < argc) {
            uint32_t v = 0u;
            if (xrisp_parse_u32_strict(argv[++i], 0u, (uint32_t)INT_MAX, false, &v) != 0) {
                fprintf(stderr, "error: invalid --fd\n");
                return 2;
            }
            fd_arg = (int)v;
            transport_specs++;
        } else if (strcmp(argv[i], "--cam-id") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, XRISP_SENSOR_ID_MAX, false, &cam_id) != 0) {
                fprintf(stderr, "error: invalid --cam-id\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--pipe-id") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, 255u, false, &pipe_id) != 0) {
                fprintf(stderr, "error: invalid --pipe-id\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--width") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 4u, XRISP_RAW_MAX_WIDTH, false, &width) != 0
                || (width % 4u) != 0u) {
                fprintf(stderr, "error: invalid --width (must be multiple of 4)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--height") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 2u, XRISP_RAW_MAX_HEIGHT, false, &height) != 0
                || (height % 2u) != 0u) {
                fprintf(stderr, "error: invalid --height (must be even)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--bits") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 10u, 14u, false, &bits) != 0
                || (bits != 10u && bits != 14u)) {
                fprintf(stderr, "error: invalid --bits (expected 14 or 10)\n");
                return 2;
            }
            have_bits = true;
        } else if (strcmp(argv[i], "--stride") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 1u, XRISP_VDEV_MAX_PAYLOAD, false, &stride) != 0) {
                fprintf(stderr, "error: invalid --stride\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--bayer") == 0 && i + 1 < argc) {
            if (xrisp_bayer_from_string(argv[++i], &bayer) != 0) {
                fprintf(stderr, "error: invalid --bayer\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--black-level") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, XRISP_RAW14_MAX_VAL, false, &black_level) != 0) {
                fprintf(stderr, "error: invalid --black-level\n");
                return 2;
            }
            have_black = true;
        } else if (strcmp(argv[i], "--exposure-ns") == 0 && i + 1 < argc) {
            if (xrisp_parse_u64_strict(argv[++i], 1u, XRISP_BYPASS_MAX_EXPOSURE_NS, false, &exposure_ns) != 0) {
                fprintf(stderr, "error: invalid --exposure-ns\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--iso") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], XRISP_BYPASS_MIN_ISO, XRISP_BYPASS_MAX_ISO, false, &iso) != 0) {
                fprintf(stderr, "error: invalid --iso\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--bypass-mask") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 1u, XRISP_BYPASS_ALL, true, &bypass_mask) != 0) {
                fprintf(stderr, "error: invalid --bypass-mask\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--frames") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 1u, 64u, false, &frames) != 0) {
                fprintf(stderr, "error: invalid --frames (1..64)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 10u, 60000u, false, &timeout_ms) != 0) {
                fprintf(stderr, "error: invalid --timeout-ms\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--meta-iova") == 0 && i + 1 < argc) {
            if (xrisp_parse_u64_strict(argv[++i], 8u, UINT64_MAX - XRISP_BYPASS_SLAB_SIZE,
                                       true, &meta_iova) != 0 || (meta_iova & 7u) != 0u) {
                fprintf(stderr, "error: invalid --meta-iova (must be non-zero 8B aligned)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--raw-iova") == 0 && i + 1 < argc) {
            if (xrisp_parse_u64_strict(argv[++i], 8u, UINT64_MAX, true, &raw_iova) != 0
                || (raw_iova & 7u) != 0u) {
                fprintf(stderr, "error: invalid --raw-iova\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--fast-msg-type") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 1u, UINT32_MAX, true, &fast_msg_type) != 0) {
                fprintf(stderr, "error: invalid --fast-msg-type\n");
                return 2;
            }
            send_fast = true;
        } else if (strcmp(argv[i], "--allow-non-raw14") == 0) {
            allow_non_raw14 = true;
        } else if (strcmp(argv[i], "--out-raw16") == 0 && i + 1 < argc) {
            out_raw16 = argv[++i];
            if (out_raw16[0] == '\0') {
                fprintf(stderr, "error: empty --out-raw16 path\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--out-pgm") == 0 && i + 1 < argc) {
            out_pgm = argv[++i];
            if (out_pgm[0] == '\0') {
                fprintf(stderr, "error: empty --out-pgm path\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--out-dng") == 0 && i + 1 < argc) {
            out_dng = argv[++i];
            if (out_dng[0] == '\0') {
                fprintf(stderr, "error: empty --out-dng path\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--json") == 0) {
            as_json = true;
        } else {
            fprintf(stderr, "error: invalid or incomplete option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (transport_specs != 1) {
        fprintf(stderr, "error: specify exactly one of --unix, --v4l2, or --fd\n");
        return 2;
    }
    if (width == 0u || height == 0u) {
        fprintf(stderr, "error: --width and --height are required\n");
        return 2;
    }
    if (!have_bits) {
        const xrisp_sensor_cap_t *cap = xrisp_sensor_get_cap((uint8_t)cam_id);
        bits = (cap && cap->supports_raw14) ? 14u : 10u;
    }
    if (!have_black)
        black_level = (bits == 14u) ? 1024u : 64u;
    if (black_level > ((bits == 14u) ? XRISP_RAW14_MAX_VAL : XRISP_RAW10_MAX_VAL)) {
        fprintf(stderr, "error: --black-level exceeds bit depth\n");
        return 2;
    }
    if (v4l2_path && (out_raw16 || out_pgm || out_dng)) {
        fprintf(stderr, "error: --v4l2 transport does not yet implement CBM DMA-BUF RAW export (-ENOTSUP)\n");
        return 1;
    }

    rc = (bits == 14u) ? xrisp_raw14_min_stride(width, &min_stride)
                       : xrisp_raw10_min_stride(width, &min_stride);
    if (rc != 0) {
        fprintf(stderr, "error: invalid geometry\n");
        return 2;
    }
    use_stride = (stride == 0u) ? min_stride : (size_t)stride;
    if (use_stride < min_stride) {
        fprintf(stderr, "error: --stride %zu < minimum %zu\n", use_stride, min_stride);
        return 2;
    }
    if (use_stride > (size_t)XRISP_VDEV_MAX_PAYLOAD / (size_t)height) {
        fprintf(stderr, "error: raw frame size overflow\n");
        return 2;
    }
    raw_cap = use_stride * (size_t)height;
    pix_count = (size_t)width * (size_t)height;
    if (pix_count > XRISP_RAW_MAX_PIXELS) {
        fprintf(stderr, "error: pixel count exceeds safety limit\n");
        return 2;
    }

    xrisp_bypass_cfg_init_default(&bcfg, (uint8_t)cam_id);
    bcfg.pipe_id = (uint8_t)pipe_id;
    bcfg.cam_id = (uint8_t)cam_id;
    bcfg.master_cam_id = (uint8_t)cam_id;
    bcfg.raw_bits = (uint8_t)bits;
    bcfg.bayer_order = (uint8_t)bayer;
    bcfg.allow_non_raw14 = allow_non_raw14 ? 1u : 0u;
    bcfg.black_level = (uint16_t)black_level;
    bcfg.width = width;
    bcfg.height = height;
    bcfg.bypass_mask = bypass_mask;
    bcfg.exposure_ns = exposure_ns;
    bcfg.frame_duration_ns = 0u; /* Derive valid default from exposure_ns */
    bcfg.iso = iso;

    /* Pre-check bypass policy locally before touching transport. */
    {
        uint8_t check_slab[XRISP_BYPASS_SLAB_SIZE];
        size_t sl = 0u;
        rc = xrisp_bypass_build_slab(meta_iova, &bcfg, check_slab, sizeof(check_slab), &sl);
        if (rc != 0) {
            fprintf(stderr, "error: invalid bypass config (cam_id=%u bits=%u): %s (%d)\n",
                    cam_id, bits, strerror(-rc), rc);
            return (rc == -ENOTSUP) ? 1 : 2;
        }
    }

    raw_buf = (uint8_t *)malloc(raw_cap);
    pix_buf = (uint16_t *)malloc(pix_count * sizeof(uint16_t));
    if (!raw_buf || !pix_buf) {
        free(raw_buf);
        free(pix_buf);
        fprintf(stderr, "error: out of memory\n");
        return 1;
    }

    if (v4l2_path != NULL && !g_atexit_registered) {
        (void)atexit(probe_atexit_cleanup);
        g_atexit_registered = true;
    }
    rc = open_transport(unix_path, v4l2_path, fd_arg, timeout_ms, &sess);
    if (rc != 0) {
        fprintf(stderr, "error: open transport failed: %s (%d)\n", strerror(-rc), rc);
        goto cleanup;
    }
    if (v4l2_path != NULL)
        g_atexit_active_sess = sess;

    rc = xrisp_cdi_probe(sess, (uint8_t)cam_id);
    if (rc != 0) {
        fprintf(stderr, "error: PROBE failed: %s (%d)\n", strerror(-rc), rc);
        goto cleanup;
    }
    rc = xrisp_cdi_open(sess, (uint8_t)cam_id);
    if (rc != 0) {
        fprintf(stderr, "error: OPEN failed: %s (%d)\n", strerror(-rc), rc);
        goto cleanup;
    }
    rc = xrisp_cdi_init(sess, (uint8_t)cam_id);
    if (rc != 0) {
        fprintf(stderr, "error: INIT failed: %s (%d)\n", strerror(-rc), rc);
        goto cleanup;
    }
    rc = xrisp_cdi_create_pipe(sess, &bcfg, meta_iova, (uint32_t)use_stride);
    if (rc != 0) {
        fprintf(stderr, "error: CREATE_PIPE failed: %s (%d)\n", strerror(-rc), rc);
        goto cleanup;
    }
    rc = xrisp_cdi_stream_on(sess);
    if (rc != 0) {
        fprintf(stderr, "error: STREAM_ON failed: %s (%d)\n", strerror(-rc), rc);
        goto cleanup;
    }

    if (send_fast) {
        uint8_t fbody[4];
        xrisp_put_le32(fbody, pipe_id);
        rc = xrisp_cdi_send_fast_msg(sess, fast_msg_type, fbody, sizeof(fbody));
        if (rc != 0) {
            fprintf(stderr, "error: FAST_MESSAGE failed: %s (%d)\n", strerror(-rc), rc);
            goto cleanup;
        }
    }

    for (f = 0u; f < frames; ++f) {
        xrisp_cdi_capture_result_t cres;
        char path_buf[PATH_MAX];

        rc = xrisp_cdi_capture_frame(sess, raw_iova, raw_buf, raw_cap, &cres);
        if (rc != 0) {
            fprintf(stderr, "error: REQUEST frame %u failed: %s (%d)\n", f, strerror(-rc), rc);
            goto cleanup;
        }
        last_shutter_ts = cres.shutter_ts_ns;

        if (cres.raw_bytes == 0u && (out_raw16 || out_pgm || out_dng)) {
            fprintf(stderr, "error: transport returned 0 raw bytes (export requires DMA-BUF mapping or virtual transport)\n");
            rc = -ENOTSUP;
            goto cleanup;
        }
        if (cres.raw_bytes > 0u) {
            rc = (bits == 14u)
                     ? xrisp_raw14_unpack(raw_buf, cres.raw_bytes, width, height,
                                          use_stride, pix_buf, pix_count)
                     : xrisp_raw10_unpack(raw_buf, cres.raw_bytes, width, height,
                                          use_stride, pix_buf, pix_count);
            if (rc != 0) {
                fprintf(stderr, "error: RAW%u unpack failed: %s (%d)\n",
                        bits, strerror(-rc), rc);
                goto cleanup;
            }

            if (out_raw16) {
                rc = format_frame_path(out_raw16, f, frames, path_buf, sizeof(path_buf));
                if (rc == 0)
                    rc = xrisp_raw16_write_file(path_buf, pix_buf, width, height, 0u);
                if (rc != 0) {
                    fprintf(stderr, "error: write raw16 failed: %s (%d)\n", strerror(-rc), rc);
                    goto cleanup;
                }
            }
            if (out_pgm) {
                uint16_t mv = (uint16_t)((bits == 14u) ? XRISP_RAW14_MAX_VAL : XRISP_RAW10_MAX_VAL);
                rc = format_frame_path(out_pgm, f, frames, path_buf, sizeof(path_buf));
                if (rc == 0)
                    rc = xrisp_pgm16_write_file(path_buf, pix_buf, width, height, mv);
                if (rc != 0) {
                    fprintf(stderr, "error: write pgm16 failed: %s (%d)\n", strerror(-rc), rc);
                    goto cleanup;
                }
            }
            if (out_dng) {
                xrisp_dng_meta_t dm;
                memset(&dm, 0, sizeof(dm));
                dm.width = width;
                dm.height = height;
                dm.raw_bits = (uint8_t)bits;
                dm.bayer_order = (uint8_t)bayer;
                dm.black_level = (uint16_t)black_level;
                dm.white_level = (uint16_t)((bits == 14u) ? XRISP_RAW14_MAX_VAL : XRISP_RAW10_MAX_VAL);
                rc = format_frame_path(out_dng, f, frames, path_buf, sizeof(path_buf));
                if (rc == 0)
                    rc = xrisp_dng_write_file(path_buf, &dm, pix_buf, pix_count);
                if (rc != 0) {
                    fprintf(stderr, "error: write dng failed: %s (%d)\n", strerror(-rc), rc);
                    goto cleanup;
                }
            }
        }
    }

    rc = xrisp_cdi_flush(sess);
    if (rc != 0) {
        fprintf(stderr, "error: FLUSH failed: %s (%d)\n", strerror(-rc), rc);
        goto cleanup;
    }
    rc = xrisp_cdi_stream_off(sess);
    if (rc != 0) {
        fprintf(stderr, "error: STREAM_OFF failed: %s (%d)\n", strerror(-rc), rc);
        goto cleanup;
    }
    rc = xrisp_cdi_destroy_pipe(sess);
    if (rc != 0) {
        fprintf(stderr, "error: DESTROY_PIPE failed: %s (%d)\n", strerror(-rc), rc);
        goto cleanup;
    }
    rc = xrisp_cdi_close(sess);
    if (rc != 0) {
        fprintf(stderr, "error: CLOSE failed: %s (%d)\n", strerror(-rc), rc);
        goto cleanup;
    }

    memset(&stats, 0, sizeof(stats));
    (void)xrisp_cdi_get_stats(sess, &stats);
    {
        int pd_rc = 0;
        int td_rc = xrisp_cdi_destroy_ex(sess, &pd_rc);
        if (v4l2_path != NULL)
            g_atexit_active_sess = NULL;
        sess = NULL;
        if (pd_rc != 0 || td_rc != 0) {
            int eff_pd = (pd_rc != 0) ? pd_rc : td_rc;
            fprintf(stderr, "error: capture succeeded but hardware power-down teardown failed: %s (%d)\n",
                    strerror(-eff_pd), eff_pd);
            if (as_json) {
                printf("{\"ok\":false,\"error\":\"hardware_powerdown_failed\","
                       "\"capture_ok\":true,\"hw_powerdown_ok\":false,\"hw_powerdown_err\":%d,"
                       "\"cam_id\":%u,\"pipe_id\":%u,\"frames\":%u}\n",
                       eff_pd, cam_id, pipe_id, frames);
            }
            free(raw_buf);
            free(pix_buf);
            return 1;
        }
    }

    if (as_json) {
        printf("{\"ok\":true,\"cam_id\":%u,\"pipe_id\":%u,\"width\":%u,\"height\":%u,"
               "\"bits\":%u,\"bayer\":\"%s\",\"frames\":%u,\"stride\":%zu,"
               "\"shutter_ts_ns\":%llu,\"tx_msgs\":%llu,\"rx_msgs\":%llu,"
               "\"rx_notifies\":%llu}\n",
               cam_id, pipe_id, width, height, bits, xrisp_bayer_to_string((uint8_t)bayer),
               frames, use_stride, (unsigned long long)last_shutter_ts,
               (unsigned long long)stats.tx_msgs, (unsigned long long)stats.rx_msgs,
               (unsigned long long)stats.rx_notifies);
    } else {
        printf("CAPTURE OK cam_id=%u %ux%u RAW%u bayer=%s frames=%u tx=%llu rx=%llu ntf=%llu\n",
               cam_id, width, height, bits, xrisp_bayer_to_string((uint8_t)bayer),
               frames, (unsigned long long)stats.tx_msgs,
               (unsigned long long)stats.rx_msgs, (unsigned long long)stats.rx_notifies);
    }

    free(raw_buf);
    free(pix_buf);
    return 0;

cleanup:
    /* xrisp_cdi_destroy runs deterministic reverse rollback according to state. */
    if (sess) {
        xrisp_cdi_destroy(sess);
        if (v4l2_path != NULL)
            g_atexit_active_sess = NULL;
    }
    free(raw_buf);
    free(pix_buf);
    return 1;
}

typedef struct cli_raw10_mock_ctx {
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t hal_fmt;
    uint32_t pipe_id;
    uint32_t resv_bytes;
    uint32_t inter_buf_cnt;
    uint32_t partial_meta_cnt;
    uint32_t expected_ee_read_wire;
    uint32_t expected_ois_fw_wire;
    uint64_t seen_port_b_iova;
    uint8_t  cam_id;
    uint8_t  bayer_order;
    int32_t  expected_mode;
    uint8_t  rx_queue[8][XRISP_PPM_ISP_WIRE_SIZE];
    uint32_t rx_head;
    uint32_t rx_tail;
    uint32_t seen_ops[16];
    uint32_t seen_count;
} cli_raw10_mock_ctx_t;

static int cli_raw10_mock_push(cli_raw10_mock_ctx_t *mc, const xrisp_ppm_isp_msg_t *im)
{
    size_t wlen = 0u;
    if (mc->rx_tail >= 8u)
        return -ENOSPC;
    if (xrisp_ppm_encode_isp(im, XRISP_PPM_WIRE_FIXED,
                             mc->rx_queue[mc->rx_tail], XRISP_PPM_ISP_WIRE_SIZE, &wlen) != 0)
        return -EINVAL;
    mc->rx_tail++;
    return 0;
}

static int cli_raw10_mock_send(void *ctx, const uint8_t *wire, size_t len, uint32_t timeout_ms)
{
    cli_raw10_mock_ctx_t *mc = (cli_raw10_mock_ctx_t *)ctx;
    xrisp_ppm_ap_msg_t am;
    xrisp_ppm_isp_msg_t im;
    int rc;

    (void)timeout_ms;
    if (!mc || !wire)
        return -EINVAL;
    rc = xrisp_ppm_decode_ap(wire, len, &am);
    if (rc != 0)
        return rc;
    if (mc->seen_count < 16u)
        mc->seen_ops[mc->seen_count++] = am.opcode;

    memset(&im, 0, sizeof(im));
    im.msg_id = am.msg_id;
    im.payload_len = XRISP_PPM_ISP_PAYLOAD_MAX;

    switch (am.opcode) {
    case XRISP_OP_PROBE:
        if (mc->expected_ee_read_wire != 0u
            && xrisp_get_le32(am.payload + 0x47u) != mc->expected_ee_read_wire)
            return -EPROTO;
        if (mc->expected_ois_fw_wire != 0u
            && (xrisp_get_le64(am.payload + 0x57u) == 0u
                || xrisp_get_le32(am.payload + 0x5fu) != mc->expected_ois_fw_wire))
            return -EPROTO;
        im.opcode = XRISP_RSP_PROBE;
        xrisp_put_le32(im.payload, XRISP_PROBE_RES_OK);
        return cli_raw10_mock_push(mc, &im);
    case XRISP_OP_OPEN:
        if (xrisp_get_le64(am.payload + 9u) == 0u)
            return -EPROTO;
        im.opcode = XRISP_RSP_OPEN;
        xrisp_put_le32(im.payload, 0u);
        return cli_raw10_mock_push(mc, &im);
    case XRISP_OP_INIT: {
        const uint8_t *slot = am.payload + 1u + (size_t)mc->cam_id * XRISP_OS4_INIT_SLOT_SIZE;
        if (slot[2] != 1u || xrisp_get_le64(slot + 87u) == 0u || xrisp_get_le32(slot + 95u) == 0u)
            return -EPROTO;
        if (mc->expected_ee_read_wire != 0u
            && xrisp_get_le32(slot + 59u) != mc->expected_ee_read_wire)
            return -EPROTO;
        if (mc->expected_ois_fw_wire != 0u
            && (xrisp_get_le64(slot + 75u) == 0u
                || xrisp_get_le32(slot + 83u) != mc->expected_ois_fw_wire))
            return -EPROTO;
        im.opcode = XRISP_RSP_INIT;
        xrisp_put_le32(im.payload, 0u);
        return cli_raw10_mock_push(mc, &im);
    }
    case XRISP_OP_CREATE_PIPE:
        if (am.payload_len < XRISP_OS4_CREATE_PIPE_PARAM_SIZE)
            return -EPROTO;
        if (am.payload[1] == '\0'
            || am.payload[74] != XRISP_OS4_PORT_B_DESC_CNT
            || xrisp_get_le64(am.payload + 75u) == 0u
            || xrisp_get_le32(am.payload + 92u) != XRISP_OS4_CMD_DMA_CNT
            || xrisp_get_le64(am.payload + 96u) == 0u
            || am.payload[119] != 0u || am.payload[120] != 0u
            || am.payload[121] != 0u || am.payload[122] != 0u
            || am.payload[123] != 0u || am.payload[124] != 0u
            || am.payload[125] != 0u || am.payload[126] != 0u)
            return -EPROTO;
        mc->seen_port_b_iova = xrisp_get_le64(am.payload + 75u);
        im.opcode = XRISP_RSP_CREATE_PIPE;
        xrisp_put_le32(im.payload + 0u, 0u);
        xrisp_put_le32(im.payload + 4u, mc->pipe_id);
        im.payload[8] = (uint8_t)mc->inter_buf_cnt;
        xrisp_put_le64(im.payload + 9u, mc->inter_buf_cnt ? mc->seen_port_b_iova : 0ULL);
        xrisp_put_le32(im.payload + 17u, mc->resv_bytes);
        return cli_raw10_mock_push(mc, &im);
    case XRISP_OP_STREAM_ON:
        if (xrisp_get_le32(am.payload) != mc->pipe_id)
            return -EPROTO;
        if (am.payload[4] != (uint8_t)mc->inter_buf_cnt)
            return -EPROTO;
        if (mc->inter_buf_cnt > 0u && xrisp_get_le64(am.payload + 5u) == 0u)
            return -EPROTO;
        if (mc->inter_buf_cnt == 0u && xrisp_get_le64(am.payload + 5u) != 0u)
            return -EPROTO;
        if (mc->resv_bytes > 0u && xrisp_get_le32(am.payload + 21u) < mc->resv_bytes)
            return -EPROTO;
        im.opcode = XRISP_RSP_STREAM_ON;
        xrisp_put_le32(im.payload, 0u);
        return cli_raw10_mock_push(mc, &im);
    case XRISP_OP_REQUEST: {
        uint64_t rid = xrisp_get_le64(am.payload + 4u);
        int32_t mode = (int32_t)xrisp_get_le32(am.payload + 12u);
        uint64_t hm = xrisp_get_le64(am.payload + 16u);
        uint64_t fm = xrisp_get_le64(am.payload + 24u);
        uint64_t eb = xrisp_get_le64(am.payload + 42u);
        xrisp_ppm_shutter_notify_t sntf;
        xrisp_ppm_isp_msg_t nmsg;
        uint32_t p;

        if (xrisp_get_le32(am.payload) != mc->pipe_id || rid == 0u || mode != mc->expected_mode)
            return -EPROTO;
        memset(&sntf, 0, sizeof(sntf));
        sntf.notify_type = XRISP_FAST_NTF_SENSOR_SHUTTER;
        sntf.cam_id = mc->cam_id;
        sntf.frame_id = rid;
        sntf.timestamp_ns = 33277870ULL * rid;
        if (xrisp_ppm_build_shutter_notify(&sntf, &nmsg) == 0) {
            rc = cli_raw10_mock_push(mc, &nmsg);
            if (rc != 0) return rc;
        }
        for (p = 0u; p < mc->partial_meta_cnt; ++p) {
            xrisp_ppm_isp_msg_t pm;
            memset(&pm, 0, sizeof(pm));
            pm.msg_id = am.msg_id;
            pm.opcode = XRISP_RSP_REQUEST_PARTIAL_META_DONE;
            pm.payload_len = XRISP_PPM_ISP_PAYLOAD_MAX;
            xrisp_put_le64(pm.payload + 4u, rid);
            xrisp_put_le64(pm.payload + 12u, hm);
            xrisp_put_le64(pm.payload + 20u, fm);
            rc = cli_raw10_mock_push(mc, &pm);
            if (rc != 0) return rc;
        }
        im.opcode = XRISP_RSP_REQUEST_DONE;
        xrisp_put_le32(im.payload + 0u, 0u);          /* status = 0 */
        xrisp_put_le64(im.payload + 4u, rid);
        im.payload[22] = am.payload[41];
        xrisp_put_le64(im.payload + 23u, eb);
        xrisp_put_le64(im.payload + 35u, rid);
        xrisp_put_le64(im.payload + 43u, hm);
        xrisp_put_le64(im.payload + 51u, fm);
        xrisp_put_le32(im.payload + 59u, mc->pipe_id); /* +59 is pipe_id, NOT status */
        return cli_raw10_mock_push(mc, &im);
    }
    case XRISP_OP_FLUSH:
        im.opcode = XRISP_RSP_FLUSH;
        xrisp_put_le32(im.payload, 0u);
        return cli_raw10_mock_push(mc, &im);
    case XRISP_OP_STREAM_OFF:
        im.opcode = XRISP_RSP_STREAM_OFF;
        xrisp_put_le32(im.payload, 0u);
        return cli_raw10_mock_push(mc, &im);
    case XRISP_OP_DESTROY_PIPE:
        im.opcode = XRISP_RSP_DESTROY_PIPE;
        xrisp_put_le32(im.payload, 0u);
        return cli_raw10_mock_push(mc, &im);
    case XRISP_OP_CLOSE:
        im.opcode = XRISP_RSP_CLOSE;
        xrisp_put_le32(im.payload, 0u);
        return cli_raw10_mock_push(mc, &im);
    default:
        return -EPROTO;
    }
}

static int cli_raw10_mock_recv(void *ctx, uint8_t *wire_buf, size_t cap,
                               size_t *out_len, uint32_t timeout_ms)
{
    cli_raw10_mock_ctx_t *mc = (cli_raw10_mock_ctx_t *)ctx;
    (void)timeout_ms;
    if (!mc || !wire_buf || !out_len || cap < XRISP_PPM_ISP_WIRE_SIZE)
        return -EINVAL;
    if (mc->rx_head >= mc->rx_tail)
        return -ETIMEDOUT;
    memcpy(wire_buf, mc->rx_queue[mc->rx_head], XRISP_PPM_ISP_WIRE_SIZE);
    mc->rx_head++;
    if (mc->rx_head == mc->rx_tail) {
        mc->rx_head = 0u;
        mc->rx_tail = 0u;
    }
    *out_len = XRISP_PPM_ISP_WIRE_SIZE;
    return 0;
}

static int cli_raw10_mock_fetch_raw(void *ctx, uint64_t frame_id, uint64_t iova,
                                    uint8_t *out_buf, size_t cap, size_t *out_len,
                                    uint32_t timeout_ms)
{
    cli_raw10_mock_ctx_t *mc = (cli_raw10_mock_ctx_t *)ctx;
    size_t pix_cnt;
    uint16_t *pix;
    uint32_t y;
    int rc;

    (void)iova;
    (void)timeout_ms;
    if (!mc || !out_buf || !out_len)
        return -EINVAL;
    pix_cnt = (size_t)mc->width * (size_t)mc->height;
    pix = (uint16_t *)malloc(pix_cnt * sizeof(uint16_t));
    if (!pix)
        return -ENOMEM;
    /* Deterministic synthetic GRBG Bayer gradient + bars in [64, 960]. */
    for (y = 0u; y < mc->height; ++y) {
        uint16_t *row = pix + (size_t)y * (size_t)mc->width;
        uint32_t x;
        for (x = 0u; x < mc->width; ++x) {
            uint32_t bar = (x * 8u) / mc->width;
            uint32_t base = 64u + bar * 96u + ((y * 128u) / mc->height);
            uint32_t ph = ((y & 1u) << 1u) | (x & 1u);
            uint32_t v = base + ph * 17u + (uint32_t)((x ^ y ^ frame_id) & 0x0fu);
            if (v > XRISP_RAW10_MAX_VAL)
                v = XRISP_RAW10_MAX_VAL;
            row[x] = (uint16_t)v;
        }
    }
    if (mc->hal_fmt == XRISP_HAL_FMT_RAW10_UNPACKED) {
        size_t row_min = (size_t)mc->width * 2u;
        size_t total = (size_t)mc->stride * (size_t)mc->height;
        if ((size_t)mc->stride < row_min || cap < total) {
            rc = -ENOSPC;
        } else {
            for (y = 0u; y < mc->height; ++y) {
                const uint16_t *sr = pix + (size_t)y * (size_t)mc->width;
                uint8_t *dr = out_buf + (size_t)y * (size_t)mc->stride;
                uint32_t x;
                for (x = 0u; x < mc->width; ++x)
                    xrisp_put_le16(dr + (size_t)x * 2u, sr[x]);
                if ((size_t)mc->stride > row_min)
                    memset(dr + row_min, 0, (size_t)mc->stride - row_min);
            }
            *out_len = total;
            rc = 0;
        }
    } else {
        rc = xrisp_raw10_pack(pix, mc->width, mc->height, out_buf, mc->stride, cap, out_len);
    }
    free(pix);
    return rc;
}

static int parse_plain16_align_str(const char *s, uint8_t *out)
{
    if (!s || !out)
        return -EINVAL;
    if (strcmp(s, "auto") == 0) {
        *out = XRISP_PLAIN16_ALIGN_AUTO;
        return 0;
    }
    if (strcmp(s, "lsb") == 0) {
        *out = XRISP_PLAIN16_ALIGN_LSB;
        return 0;
    }
    if (strcmp(s, "msb") == 0) {
        *out = XRISP_PLAIN16_ALIGN_MSB;
        return 0;
    }
    if (strcmp(s, "raw16") == 0) {
        *out = XRISP_PLAIN16_ALIGN_RAW16;
        return 0;
    }
    return -EINVAL;
}

static void print_raw10_link_hex(const xrisp_cdi_raw10_diag_t *d)
{
    size_t n = (size_t)d->link_count * XRISP_OS4_LINK_DESC_SIZE;
    size_t i;
    if (n > sizeof(d->link_bytes))
        n = sizeof(d->link_bytes);
    for (i = 0u; i < n; ++i)
        printf("%02x", (unsigned)d->link_bytes[i]);
}

static void print_raw10_create_pipe_hex(const xrisp_cdi_raw10_diag_t *d)
{
    size_t i;
    if (!d->has_create_pipe_payload)
        return;
    for (i = 0u; i < sizeof(d->create_pipe_payload); ++i)
        printf("%02x", (unsigned)d->create_pipe_payload[i]);
}

typedef struct {
    bool capture_ok;
    int  capture_rc;
    int  sensor_powerdown_rc;
    int  isp_powerdown_rc;
    int  teardown_rc;
    int  file_write_rc;
} raw10_outcome_t;

static int raw10_outcome_eff_pd_rc(const raw10_outcome_t *o)
{
    if (!o)
        return 0;
    if (o->sensor_powerdown_rc != 0)
        return o->sensor_powerdown_rc;
    if (o->isp_powerdown_rc != 0)
        return o->isp_powerdown_rc;
    return o->teardown_rc;
}

static void emit_raw10_json_outcome(bool ok, const char *mode_name, const char *err_code_str,
                                    const char *msg, const xrisp_cdi_raw10_diag_t *d,
                                    const xrisp_raw10_stats_t *st, bool have_stats,
                                    const raw10_outcome_t *outcome)
{
    int eff_pd_rc = raw10_outcome_eff_pd_rc(outcome);
    bool cap_ok = outcome ? outcome->capture_ok : ok;
    int cap_err = outcome ? outcome->capture_rc : (ok ? 0 : d->err_code);
    int sns_pd_err = outcome ? outcome->sensor_powerdown_rc : 0;
    int isp_pd_err = outcome ? outcome->isp_powerdown_rc : 0;
    int fw_err = outcome ? outcome->file_write_rc : 0;

    printf("{\"ok\":%s,\"mode\":", ok ? "true" : "false");
    print_json_str(mode_name);
    printf(",\"stage\":");
    print_json_str(xrisp_raw10_stage_name(d->stage));
    printf(",\"err\":%d,\"capture_ok\":%s,\"capture_err\":%d,"
           "\"hw_powerdown_ok\":%s,\"hw_powerdown_err\":%d,"
           "\"sensor_powerdown_ok\":%s,\"sensor_powerdown_err\":%d,"
           "\"isp_powerdown_ok\":%s,\"isp_powerdown_err\":%d,"
           "\"file_write_ok\":%s,\"file_write_err\":%d",
           d->err_code,
           cap_ok ? "true" : "false", cap_err,
           (eff_pd_rc == 0) ? "true" : "false", eff_pd_rc,
           (sns_pd_err == 0) ? "true" : "false", sns_pd_err,
           (isp_pd_err == 0) ? "true" : "false", isp_pd_err,
           (fw_err == 0) ? "true" : "false", fw_err);
    if (!ok) {
        printf(",\"error\":");
        print_json_str(err_code_str ? err_code_str : "capture_raw10_failed");
        if (msg) {
            printf(",\"message\":");
            print_json_str(msg);
        }
    }
    printf(",\"cam_id\":%u,\"sensor_mode\":%d,\"width\":%u,\"height\":%u,"
           "\"pixel_stride\":%u,\"stride\":%u,\"frame_bytes\":%u,\"bayer\":\"%s\",\"hal_fmt\":%u,"
           "\"hal_node_id\":%u,\"hal_port_id\":%u,\"intent\":%u,"
           "\"with_ae_link\":%s,\"link_count\":%u,\"link_hex\":\"",
           (unsigned)d->cam_id, d->sensor_mode, d->width, d->height,
           d->pixel_stride, d->stride_bytes, d->frame_bytes,
           xrisp_bayer_to_string(d->bayer_order),
           d->hal_fmt, (unsigned)d->hal_node_id, (unsigned)d->hal_port_id,
           (unsigned)d->capture_intent, d->with_ae_link ? "true" : "false",
           (unsigned)d->link_count);
    print_raw10_link_hex(d);
    printf("\",\"pipe_name\":");
    print_json_str(d->pipe_name);
    printf(",\"pipe_setting_sensor_mode\":%d,\"port_b_cnt\":%u,\"cmd_dma_cnt\":%u,"
           "\"fw_meta_section_index\":[%u,%u,%u,%u,%u,%u,%u,%u],"
           "\"link_iova\":\"0x%llx\",\"port_b_iova\":\"0x%llx\","
           "\"ext_port_iova\":\"0x%llx\",\"cmd_dma_iova\":\"0x%llx\","
           "\"inter_buf_desc_iova\":\"0x%llx\",\"inter_buf_array_iova\":\"0x%llx\","
           "\"inter_buf_mpu_count\":%u,\"inter_buf_mpu_bytes\":%llu,"
           "\"inter_buf_dma_count\":%u,\"inter_buf_dma_bytes\":%llu,"
           "\"create_pipe_wire_offsets\":{\"pipe_name\":\"0x0d\",\"link_cnt\":\"0x4d\","
           "\"port_b_cnt\":\"0x56\",\"port_b_iova\":\"0x57\",\"ext_port_cnt\":\"0x5f\","
           "\"cmd_dma_cnt\":\"0x68\",\"cmd_dma_iova\":\"0x6c\",\"pipe_setting_iova\":\"0x74\","
           "\"tuning_mode_key\":\"0x7c\",\"fw_meta_section_index\":\"0x83\","
           "\"pipe_setting_sensor_mode\":\"0x0c\"},\"create_pipe_payload_hex\":\"",
           d->pipe_setting_sensor_mode, (unsigned)d->port_b_cnt, d->cmd_dma_cnt,
           (unsigned)d->fw_meta_section_index[0], (unsigned)d->fw_meta_section_index[1],
           (unsigned)d->fw_meta_section_index[2], (unsigned)d->fw_meta_section_index[3],
           (unsigned)d->fw_meta_section_index[4], (unsigned)d->fw_meta_section_index[5],
           (unsigned)d->fw_meta_section_index[6], (unsigned)d->fw_meta_section_index[7],
           (unsigned long long)d->link_iova, (unsigned long long)d->port_b_iova,
           (unsigned long long)d->ext_port_iova, (unsigned long long)d->cmd_dma_iova,
           (unsigned long long)d->inter_buf_desc_iova,
           (unsigned long long)d->inter_buf_array_iova,
           d->inter_buf_mpu_count, (unsigned long long)d->inter_buf_mpu_bytes,
           d->inter_buf_dma_count, (unsigned long long)d->inter_buf_dma_bytes);
    print_raw10_create_pipe_hex(d);
    printf("\",\"pipe_id\":%u,\"req_id\":%llu,\"iova_region_id\":%u,"
           "\"mpu_total_bytes\":%llu,\"expected_chip_id\":\"0x%04x\","
           "\"i2c_addr_7bit\":\"0x%02x\",\"has_sensormod_mode_cfa\":%s,"
           "\"sensormod_mode_cfa\":%u,"
           "\"default_tuning_entries\":%u,\"default_tuning_bytes\":%u,"
           "\"default_tuning_reloc_modules\":%u,\"default_tuning_reloc_entries\":%u,"
           "\"default_tuning_reloc_dedup\":%u,\"default_tuning_reloc_ptrs\":%u,"
           "\"has_sensor_tuning\":%s,\"sensor_tuning_entries\":%u,"
           "\"sensor_tuning_bytes\":%u,"
           "\"sensor_tuning_reloc_modules\":%u,\"sensor_tuning_reloc_entries\":%u,"
           "\"sensor_tuning_reloc_dedup\":%u,\"sensor_tuning_reloc_ptrs\":%u,"
           "\"tuning_swapped\":%s,"
           "\"default_tuning_iova\":\"0x%llx\",\"sensor_tuning_iova\":\"0x%llx\","
           "\"hal_meta_iova\":\"0x%llx\",\"fw_meta_iova\":\"0x%llx\","
           "\"pipe_setting_iova\":\"0x%llx\",\"mss_buf_iova\":\"0x%llx\","
           "\"mss_buf_size\":%u,\"mss_cbp_count\":%u,"
           "\"raw_buf_iova\":\"0x%llx\",\"inter_buf_cnt\":%u,"
           "\"reserved_buf_size_fw\":%u,\"reserved_buf_alloc_bytes\":%u,"
           "\"probe_result\":%u,\"partial_meta_done_count\":%u,"
           "\"got_request_done\":%s,\"request_done_status\":%u,"
           "\"request_done_pipe_id\":%u,"
           "\"request_done_buf_cnt\":%u,\"raw_bytes_read\":%zu,"
           "\"shutter_ts_ns\":%llu,\"isp_ts_ns\":%llu,\"elapsed_ms\":%llu,"
           "\"flush_sent\":%s,\"stream_off_sent\":%s,"
           "\"destroy_pipe_sent\":%s,\"close_sent\":%s,"
           "\"ipc_teardown_skipped\":%s,\"teardown_ipc_first_err\":%d,"
           "\"sensor_powered\":%s,\"sensor_power_down_sent\":%s,"
           "\"power_up_steps\":%u,\"power_down_steps\":%u,"
           "\"power_up_rc\":%d,\"power_down_rc\":%d,"
           "\"interrupted\":%s,\"wdt_event_received\":%s,"
           "\"edr_captured\":%s,\"edr_type\":\"%s\",\"edr_modid\":\"0x%08x\","
           "\"with_eeprom\":%s,\"cam3_bob2_applied\":%s,"
           "\"raw_eeprom_present\":%s,\"eeprom_raw_bytes\":%u,"
           "\"eeprom_read_wire_bytes\":%u,\"eeprom_read_alloc_bytes\":%u,"
           "\"eeprom_write_wire_bytes\":%u,\"eeprom_write_alloc_bytes\":%u,"
           "\"eeprom_bus_type\":%u,\"eeprom_start_addr\":\"0x%04x\","
           "\"ois_fw_required\":%s,\"ois_fw_loaded\":%s,"
           "\"ois_fw_iova\":\"0x%llx\",\"ois_fw_wire_bytes\":%u,\"ois_fw_alloc_bytes\":%u,"
           "\"split_sensor_tuning_region\":%s,\"tuning_iova_region_id\":%u,"
           "\"primary_mpu_bytes\":%llu,\"tuning_mpu_bytes\":%llu,"
           "\"has_sensormod_mode_info\":%s,\"sensormod_mode_width\":%u,"
           "\"sensormod_mode_height\":%u,\"sensormod_mode_bit_depth\":%u,"
           "\"sensormod_mode_mipi_dt\":\"0x%02x\",\"sensormod_mode_vc_count\":%u,"
           "\"sensormod_mode_fps_milli\":%u",
           d->pipe_id, (unsigned long long)d->req_id, d->iova_region_id,
           (unsigned long long)d->mpu_total_bytes, d->expected_chip_id,
           d->i2c_addr_7bit, d->has_sensormod_mode_cfa ? "true" : "false",
           d->sensormod_mode_cfa,
           d->default_tuning_entries, d->default_tuning_bytes,
           d->default_tuning_reloc_modules, d->default_tuning_reloc_entries,
           d->default_tuning_reloc_dedup, d->default_tuning_reloc_ptrs,
           d->has_sensor_tuning ? "true" : "false",
           d->sensor_tuning_entries, d->sensor_tuning_bytes,
           d->sensor_tuning_reloc_modules, d->sensor_tuning_reloc_entries,
           d->sensor_tuning_reloc_dedup, d->sensor_tuning_reloc_ptrs,
           d->tuning_swapped ? "true" : "false",
           (unsigned long long)d->default_tuning_iova,
           (unsigned long long)d->sensor_tuning_iova,
           (unsigned long long)d->hal_meta_iova,
           (unsigned long long)d->fw_meta_iova,
           (unsigned long long)d->pipe_setting_iova,
           (unsigned long long)d->mss_buf_iova,
           d->mss_buf_size, d->mss_cbp_count,
           (unsigned long long)d->raw_buf_iova,
           (unsigned)d->inter_buf_cnt,
           d->reserved_buf_size_fw, d->reserved_buf_alloc_bytes,
           d->probe_result_mask, d->partial_meta_done_count,
           d->got_request_done ? "true" : "false",
           d->request_done_status, d->request_done_pipe_id,
           (unsigned)d->request_done_buf_cnt,
           d->raw_bytes_read,
           (unsigned long long)d->shutter_ts_ns,
           (unsigned long long)d->isp_ts_ns,
           (unsigned long long)d->elapsed_ms,
           d->flush_sent ? "true" : "false",
           d->stream_off_sent ? "true" : "false",
           d->destroy_pipe_sent ? "true" : "false",
           d->close_sent ? "true" : "false",
           d->ipc_teardown_skipped ? "true" : "false",
           d->teardown_ipc_first_err,
           d->sensor_powered ? "true" : "false",
           d->sensor_power_down_sent ? "true" : "false",
           d->power_up_steps, d->power_down_steps,
           d->power_up_rc, d->power_down_rc,
           d->interrupted ? "true" : "false",
           d->wdt_event_received ? "true" : "false",
           d->edr_captured ? "true" : "false",
           d->edr_captured ? xrisp_edr_type_name(d->edr_event.type) : "NONE",
           d->edr_modid,
           d->with_eeprom ? "true" : "false",
           d->cam3_bob2_applied ? "true" : "false",
           d->raw_eeprom_present ? "true" : "false",
           d->eeprom_raw_bytes,
           d->eeprom_read_wire_bytes, d->eeprom_read_alloc_bytes,
           d->eeprom_write_wire_bytes, d->eeprom_write_alloc_bytes,
           d->eeprom_bus_type, d->eeprom_start_addr,
           d->ois_fw_required ? "true" : "false",
           d->ois_fw_loaded ? "true" : "false",
           (unsigned long long)d->ois_fw_iova,
           d->ois_fw_wire_bytes, d->ois_fw_alloc_bytes,
           d->split_sensor_tuning_region ? "true" : "false",
           d->tuning_iova_region_id,
           (unsigned long long)d->primary_mpu_bytes,
           (unsigned long long)d->tuning_mpu_bytes,
           d->has_sensormod_mode_info ? "true" : "false",
           d->sensormod_mode_width, d->sensormod_mode_height,
           d->sensormod_mode_bit_depth, d->sensormod_mode_mipi_dt,
           d->sensormod_mode_vc_count, d->sensormod_mode_fps_milli);
    if (have_stats && st) {
        size_t b;
        printf(",\"stats\":{\"pixel_count\":%llu,\"sample_bits\":%u,\"msb_shift\":%u,"
               "\"plain16_align_ambiguous\":%s,"
               "\"min\":%u,\"max\":%u,"
               "\"mean\":%.4f,\"variance\":%.4f,\"nonzero_pct\":%.4f,"
               "\"saturated_count\":%llu,\"entropy_bits\":%.6f,"
               "\"sentinel_changed_pct\":%.4f,\"dma_overwritten\":%s,"
               "\"non_trivial\":%s,\"chan_mean\":[%.4f,%.4f,%.4f,%.4f],\"hist_16\":[",
               (unsigned long long)st->pixel_count,
               (unsigned)st->sample_bits, (unsigned)st->msb_shift,
               st->plain16_align_ambiguous ? "true" : "false",
               (unsigned)st->min_val,
               (unsigned)st->max_val, st->mean, st->variance, st->nonzero_pct,
               (unsigned long long)st->saturated_count, st->entropy_bits,
               st->sentinel_changed_pct,
               st->dma_overwritten ? "true" : "false",
               st->non_trivial ? "true" : "false",
               st->chan_mean[0], st->chan_mean[1], st->chan_mean[2], st->chan_mean[3]);
        for (b = 0u; b < 16u; ++b)
            printf("%s%u", (b == 0u) ? "" : ",", st->hist_16[b]);
        printf("]}");
    }
    printf("}\n");
}

static void emit_raw10_json(bool ok, const char *mode_name, const char *err_code_str,
                            const char *msg, const xrisp_cdi_raw10_diag_t *d,
                            const xrisp_raw10_stats_t *st, bool have_stats)
{
    raw10_outcome_t o;
    memset(&o, 0, sizeof(o));
    o.capture_ok = ok;
    o.capture_rc = ok ? 0 : d->err_code;
    emit_raw10_json_outcome(ok, mode_name, err_code_str, msg, d, st, have_stats, &o);
}

static const char *classify_raw10_err(const xrisp_cdi_raw10_diag_t *d, int rc)
{
    if (d->tuning_swapped)
        return "tuning_bin_swapped";
    if (d->cam_id == XRISP_STEP9_DEFAULT_CAM_ID
        && d->sensor_mode == XRISP_STEP9_FORBIDDEN_S5KJN1_MODE6)
        return "forbidden_sensor_mode6";
    if (d->hal_port_id == XRISP_HAL_PORT_FE_FULLRAW_L
        || d->hal_port_id == XRISP_FW_PORT_FE_FULLRAW_L
        || d->hal_port_id == XRISP_FW_PORT_FE_FULLRAW_S)
        return "forbidden_raw10_port";
    switch (d->validate_err_kind) {
    case XRISP_RAW10_VERR_FRAME_OVERFLOW:     return "frame_size_overflow";
    case XRISP_RAW10_VERR_EEPROM_MISSING:     return "eeprom_not_present";
    case XRISP_RAW10_VERR_EEPROM_OVERFLOW:    return "eeprom_size_overflow";
    case XRISP_RAW10_VERR_OIS_SIZE_MISMATCH:  return "ois_fw_size_mismatch";
    case XRISP_RAW10_VERR_OIS_NOT_APPLICABLE: return "ois_fw_not_applicable";
    default: break;
    }
    if (rc == -EFBIG) {
        if (d->stage == XRISP_RAW10_STAGE_ALLOC_RESV_BUF)
            return "reserved_buf_overflow";
        if (d->stage == XRISP_RAW10_STAGE_ALLOC_INTER_BUFS)
            return "inter_buf_overflow";
        return "mpu_region_overflow";
    }
    if (rc == -EINTR)
        return "interrupted";
    if (rc == -ETIMEDOUT)
        return "timeout";
    if (rc == -EBADMSG)
        return "invalid_binary_format";
    if (rc == -EPROTO)
        return "protocol_error";
    if (rc == -EREMOTEIO)
        return "isp_remote_error";
    if (rc == -ENOTSUP)
        return "unsupported_config";
    return "capture_raw10_failed";
}

static void zero_raw10_diag_iovas(xrisp_cdi_raw10_diag_t *d)
{
    if (!d)
        return;
    d->tuning_iova_region_id = 0u;
    d->ois_fw_iova = 0u;
    d->raw_buf_iova = 0u;
    d->default_tuning_iova = 0u;
    d->sensor_tuning_iova = 0u;
    d->default_tuning_reloc_modules = 0u;
    d->default_tuning_reloc_entries = 0u;
    d->default_tuning_reloc_dedup = 0u;
    d->default_tuning_reloc_ptrs = 0u;
    d->sensor_tuning_reloc_modules = 0u;
    d->sensor_tuning_reloc_entries = 0u;
    d->sensor_tuning_reloc_dedup = 0u;
    d->sensor_tuning_reloc_ptrs = 0u;
    d->hal_meta_iova = 0u;
    d->fw_meta_iova = 0u;
    d->pipe_setting_iova = 0u;
    d->mss_buf_iova = 0u;
    d->link_iova = 0u;
    d->port_b_iova = 0u;
    d->ext_port_iova = 0u;
    d->cmd_dma_iova = 0u;
    d->inter_buf_desc_iova = 0u;
    d->inter_buf_array_iova = 0u;
    d->resv_buf_iova = 0u;
    d->port_b_cnt = 0u;
    d->cmd_dma_cnt = 0u;
    d->pipe_name[0] = '\0';
    memset(d->fw_meta_section_index, 0, sizeof(d->fw_meta_section_index));
    d->has_create_pipe_payload = 0u;
    memset(d->create_pipe_payload, 0, sizeof(d->create_pipe_payload));
}

static int cmd_capture_raw10(int argc, char **argv)
{
    const char *v4l2_path = NULL;
    const char *sm_path = NULL;
    const char *def_tun_path = NULL;
    const char *sns_tun_path = NULL;
    const char *ois_fw_path = NULL;
    const char *fuse_id = NULL;
    const char *edr_dev = NULL;
    const char *out_raw = NULL;
    const char *out_raw16 = NULL;
    const char *out_pgm = NULL;
    const char *out_dng = NULL;
    const char *out_prev_pgm = NULL;
    const char *out_prev_ppm = NULL;
    const char *mode_name = "v4l2";
    bool dry_run = false;
    bool mock_mode = false;
    bool with_ae_link = true; /* Default ON: OS4 R82 FE->AE pipeline requires FE:65->AE_SRV:500 */
    bool ae_link_on_seen = false;
    bool ae_link_off_seen = false;
    bool with_eeprom = false;
    bool power_sensor = false;
    bool cam3_bob2_mldo6 = false;
    bool as_json = false;
    int mode_specs = 0;
    uint32_t cam_id = XRISP_STEP9_DEFAULT_CAM_ID;
    bool cam_id_set = false;
    uint32_t sensor_mode = (uint32_t)XRISP_STEP9_DEFAULT_SENSOR_MODE;
    bool sensor_mode_set = false;
    uint32_t width = XRISP_STEP9_DEFAULT_WIDTH;
    bool width_set = false;
    uint32_t height = XRISP_STEP9_DEFAULT_HEIGHT;
    bool height_set = false;
    uint32_t stride = 0u;
    uint32_t hal_fmt = XRISP_HAL_FMT_RAW10_PACKED;
    uint8_t plain16_align = XRISP_PLAIN16_ALIGN_AUTO;
    uint32_t black_level = XRISP_STEP9_DEFAULT_BLACK_LEVEL;
    bool black_level_set = false;
    uint32_t white_level = 0u;
    bool white_level_set = false;
    uint32_t intent = XRISP_CAPTURE_INTENT_PREVIEW;
    uint32_t port_id = XRISP_HAL_PORT_FE_SDI_IMGRAW0;
    uint32_t timeout_ms = 3000u;
    uint32_t demosaic_scale = 4u;
    uint32_t demosaic_shift = 0u;
    uint32_t mock_partial = 1u;
    uint32_t mock_resv = 0u;
    uint32_t mock_inter_bufs = 0u;
    bool mock_opt_set = false;
    xrisp_bayer_order_t bayer = XRISP_BAYER_GRBG;
    bool bayer_set = false;
    const xrisp_camera_raw10_profile_t *cam_prof = NULL;
    xrisp_cdi_raw10_opts_t opts;
    xrisp_cdi_raw10_diag_t diag;
    xrisp_raw10_stats_t *stats = NULL;
    uint8_t *sm_buf = NULL;
    size_t sm_len = 0u;
    uint8_t *def_buf = NULL;
    size_t def_len = 0u;
    uint8_t *sns_buf = NULL;
    size_t sns_len = 0u;
    uint8_t *ois_buf = NULL;
    size_t ois_len = 0u;
    uint8_t *raw_buf = NULL;
    uint16_t *pix_buf = NULL;
    xrisp_cdi_session_t *sess = NULL;
    struct sigaction old_int, old_term, old_hup;
    bool int_installed = false;
    bool term_installed = false;
    bool hup_installed = false;
    bool have_stats = false;
    int i, rc = 0;
    raw10_outcome_t outcome;
    int exit_code = 1;

    memset(&outcome, 0, sizeof(outcome));

    memset(&diag, 0, sizeof(diag));
    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--v4l2") == 0 && i + 1 < argc) {
            v4l2_path = argv[++i];
            if (v4l2_path[0] == '\0') { fprintf(stderr, "error: empty --v4l2\n"); return 2; }
            mode_specs++;
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = true;
            mode_specs++;
        } else if (strcmp(argv[i], "--mock") == 0) {
            mock_mode = true;
            mode_specs++;
        } else if (strcmp(argv[i], "--sensormodule") == 0 && i + 1 < argc) {
            sm_path = argv[++i];
            if (sm_path[0] == '\0') { fprintf(stderr, "error: empty --sensormodule\n"); return 2; }
        } else if (strcmp(argv[i], "--default-tuning-bin") == 0 && i + 1 < argc) {
            def_tun_path = argv[++i];
            if (def_tun_path[0] == '\0') { fprintf(stderr, "error: empty --default-tuning-bin\n"); return 2; }
        } else if (strcmp(argv[i], "--sensor-tuning-bin") == 0 && i + 1 < argc) {
            sns_tun_path = argv[++i];
            if (sns_tun_path[0] == '\0') { fprintf(stderr, "error: empty --sensor-tuning-bin\n"); return 2; }
        } else if (strcmp(argv[i], "--ois-fw") == 0 && i + 1 < argc) {
            ois_fw_path = argv[++i];
            if (ois_fw_path[0] == '\0') { fprintf(stderr, "error: empty --ois-fw\n"); return 2; }
        } else if ((strcmp(argv[i], "--cam-id") == 0 || strcmp(argv[i], "--cam") == 0) && i + 1 < argc) {
            uint32_t parsed_cam = 0u;
            if (xrisp_parse_u32_strict(argv[++i], 0u, XRISP_ISP_CAM_ID_MAX, false, &parsed_cam) != 0) {
                fprintf(stderr, "error: invalid --cam/--cam-id (0..3)\n"); return 2;
            }
            if (cam_id_set && parsed_cam != cam_id) {
                fprintf(stderr, "error: conflicting --cam / --cam-id values (%u vs %u)\n",
                        cam_id, parsed_cam);
                return 2;
            }
            cam_id = parsed_cam;
            cam_id_set = true;
        } else if (strcmp(argv[i], "--sensor-mode") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, 63u, false, &sensor_mode) != 0) {
                fprintf(stderr, "error: invalid --sensor-mode (0..63)\n"); return 2;
            }
            sensor_mode_set = true;
        } else if (strcmp(argv[i], "--width") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 4u, XRISP_RAW_MAX_WIDTH, false, &width) != 0
                || (width % 4u) != 0u) {
                fprintf(stderr, "error: invalid --width (multiple of 4)\n"); return 2;
            }
            width_set = true;
        } else if (strcmp(argv[i], "--height") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 2u, XRISP_RAW_MAX_HEIGHT, false, &height) != 0
                || (height % 2u) != 0u) {
                fprintf(stderr, "error: invalid --height (even)\n"); return 2;
            }
            height_set = true;
        } else if (strcmp(argv[i], "--stride") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 16u, XRISP_VDEV_MAX_PAYLOAD, false, &stride) != 0) {
                fprintf(stderr, "error: invalid --stride\n"); return 2;
            }
        } else if (strcmp(argv[i], "--format") == 0 && i + 1 < argc) {
            const char *fstr = argv[++i];
            if (strcmp(fstr, "packed") == 0 || strcmp(fstr, "raw10") == 0) {
                hal_fmt = XRISP_HAL_FMT_RAW10_PACKED;
            } else if (strcmp(fstr, "unpacked") == 0 || strcmp(fstr, "plain16") == 0) {
                hal_fmt = XRISP_HAL_FMT_RAW10_UNPACKED;
            } else {
                fprintf(stderr, "error: invalid --format (expected packed|unpacked)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--plain16-align") == 0 && i + 1 < argc) {
            if (parse_plain16_align_str(argv[++i], &plain16_align) != 0) {
                fprintf(stderr, "error: invalid --plain16-align (expected auto|lsb|msb|raw16)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--bayer") == 0 && i + 1 < argc) {
            if (xrisp_bayer_from_string(argv[++i], &bayer) != 0) {
                fprintf(stderr, "error: invalid --bayer\n"); return 2;
            }
            bayer_set = true;
        } else if (strcmp(argv[i], "--black-level") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, 65535u, false, &black_level) != 0) {
                fprintf(stderr, "error: invalid --black-level (0..65535)\n"); return 2;
            }
            black_level_set = true;
        } else if (strcmp(argv[i], "--white-level") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 1u, 65535u, false, &white_level) != 0) {
                fprintf(stderr, "error: invalid --white-level (1..65535)\n"); return 2;
            }
            white_level_set = true;
        } else if (strcmp(argv[i], "--intent") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, XRISP_CAPTURE_INTENT_STILL, false, &intent) != 0) {
                fprintf(stderr, "error: invalid --intent (0..2)\n"); return 2;
            }
        } else if (strcmp(argv[i], "--port-id") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 1u, 65535u, true, &port_id) != 0) {
                fprintf(stderr, "error: invalid --port-id\n"); return 2;
            }
        } else if (strcmp(argv[i], "--with-ae-link") == 0) {
            with_ae_link = true;
            ae_link_on_seen = true;
        } else if (strcmp(argv[i], "--no-ae-link") == 0) {
            with_ae_link = false;
            ae_link_off_seen = true;
        } else if (strcmp(argv[i], "--with-eeprom") == 0) {
            with_eeprom = true;
        } else if (strcmp(argv[i], "--power-sensor") == 0) {
            power_sensor = true;
        } else if (strcmp(argv[i], "--cam3-bob2-mldo6") == 0) {
            cam3_bob2_mldo6 = true;
        } else if (strcmp(argv[i], "--fuse-id") == 0 && i + 1 < argc) {
            fuse_id = argv[++i];
            if (fuse_id[0] == '\0') { fprintf(stderr, "error: empty --fuse-id\n"); return 2; }
        } else if (strcmp(argv[i], "--edr-dev") == 0 && i + 1 < argc) {
            edr_dev = argv[++i];
            if (edr_dev[0] == '\0') { fprintf(stderr, "error: empty --edr-dev\n"); return 2; }
        } else if (strcmp(argv[i], "--timeout-ms") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 10u, XRISP_STEP9_MAX_TIMEOUT_MS, false, &timeout_ms) != 0) {
                fprintf(stderr, "error: invalid --timeout-ms (10..5000)\n"); return 2;
            }
        } else if (strcmp(argv[i], "--out-raw") == 0 && i + 1 < argc) {
            out_raw = argv[++i];
            if (out_raw[0] == '\0') { fprintf(stderr, "error: empty --out-raw\n"); return 2; }
        } else if (strcmp(argv[i], "--out-raw16") == 0 && i + 1 < argc) {
            out_raw16 = argv[++i];
            if (out_raw16[0] == '\0') { fprintf(stderr, "error: empty --out-raw16\n"); return 2; }
        } else if (strcmp(argv[i], "--out-pgm") == 0 && i + 1 < argc) {
            out_pgm = argv[++i];
            if (out_pgm[0] == '\0') { fprintf(stderr, "error: empty --out-pgm\n"); return 2; }
        } else if (strcmp(argv[i], "--out-dng") == 0 && i + 1 < argc) {
            out_dng = argv[++i];
            if (out_dng[0] == '\0') { fprintf(stderr, "error: empty --out-dng\n"); return 2; }
        } else if (strcmp(argv[i], "--out-preview-pgm") == 0 && i + 1 < argc) {
            out_prev_pgm = argv[++i];
            if (out_prev_pgm[0] == '\0') { fprintf(stderr, "error: empty --out-preview-pgm\n"); return 2; }
        } else if (strcmp(argv[i], "--out-preview-ppm") == 0 && i + 1 < argc) {
            out_prev_ppm = argv[++i];
            if (out_prev_ppm[0] == '\0') { fprintf(stderr, "error: empty --out-preview-ppm\n"); return 2; }
        } else if (strcmp(argv[i], "--demosaic-scale") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 1u, 64u, false, &demosaic_scale) != 0) {
                fprintf(stderr, "error: invalid --demosaic-scale (1..64)\n"); return 2;
            }
        } else if (strcmp(argv[i], "--demosaic-shift") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, 6u, false, &demosaic_shift) != 0) {
                fprintf(stderr, "error: invalid --demosaic-shift (0..6)\n"); return 2;
            }
        } else if (strcmp(argv[i], "--mock-partial-meta") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, 4u, false, &mock_partial) != 0) {
                fprintf(stderr, "error: invalid --mock-partial-meta (0..4)\n"); return 2;
            }
            mock_opt_set = true;
        } else if (strcmp(argv[i], "--mock-resv-bytes") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, XRISP_VDEV_MAX_PAYLOAD, true, &mock_resv) != 0) {
                fprintf(stderr, "error: invalid --mock-resv-bytes\n"); return 2;
            }
            mock_opt_set = true;
        } else if (strcmp(argv[i], "--mock-inter-bufs") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, XRISP_OS4_INTER_BUF_MAX, false,
                                       &mock_inter_bufs) != 0) {
                fprintf(stderr, "error: invalid --mock-inter-bufs (0..32)\n"); return 2;
            }
            mock_opt_set = true;
        } else if (strcmp(argv[i], "--json") == 0) {
            as_json = true;
        } else {
            fprintf(stderr, "error: invalid or incomplete option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (ae_link_on_seen && ae_link_off_seen) {
        fprintf(stderr, "error: --with-ae-link and --no-ae-link are mutually exclusive\n");
        return 2;
    }
    if (hal_fmt == XRISP_HAL_FMT_RAW10_PACKED && black_level > XRISP_RAW10_MAX_VAL) {
        fprintf(stderr, "error: --black-level %u exceeds 10-bit max (1023) for packed format\n",
                black_level);
        return 2;
    }
    if (white_level_set && hal_fmt == XRISP_HAL_FMT_RAW10_PACKED && white_level > XRISP_RAW10_MAX_VAL) {
        fprintf(stderr, "error: --white-level %u exceeds 10-bit max (1023) for packed format\n",
                white_level);
        return 2;
    }
    if (white_level_set && black_level_set && black_level > white_level) {
        fprintf(stderr, "error: --black-level %u exceeds --white-level %u\n",
                black_level, white_level);
        return 2;
    }
    if (mode_specs != 1) {
        fprintf(stderr, "error: specify exactly one of --v4l2, --dry-run, or --mock\n");
        return 2;
    }
    if (!sm_path || !def_tun_path) {
        fprintf(stderr, "error: --sensormodule and --default-tuning-bin are required\n");
        return 2;
    }
    if (mock_mode && power_sensor) {
        fprintf(stderr, "error: --power-sensor is only valid with --v4l2 or --dry-run\n");
        return 2;
    }
    if (cam3_bob2_mldo6 && (!power_sensor || cam_id != 3u)) {
        fprintf(stderr, "error: --cam3-bob2-mldo6 requires --power-sensor and --cam 3\n");
        return 2;
    }
    if (mock_opt_set && !mock_mode) {
        fprintf(stderr, "error: --mock-partial-meta/--mock-resv-bytes/--mock-inter-bufs require --mock\n");
        return 2;
    }
    mode_name = dry_run ? "dry-run" : (mock_mode ? "mock" : "v4l2");

    cam_prof = xrisp_camera_get_raw10_profile((uint8_t)cam_id);
    if (cam_prof) {
        if (!sensor_mode_set)
            sensor_mode = (uint32_t)cam_prof->default_sensor_mode;
        if (!width_set)
            width = cam_prof->default_width;
        if (!height_set)
            height = cam_prof->default_height;
        if (!bayer_set)
            bayer = (xrisp_bayer_order_t)cam_prof->default_bayer_order;
        if (!black_level_set)
            black_level = cam_prof->default_black_level_10b;
    }
    if (hal_fmt == XRISP_HAL_FMT_RAW10_PACKED
        || plain16_align == XRISP_PLAIN16_ALIGN_LSB
        || plain16_align == XRISP_PLAIN16_ALIGN_MSB) {
        if (black_level > XRISP_RAW10_MAX_VAL) {
            fprintf(stderr, "error: --black-level %u exceeds 10-bit max (1023)\n", black_level);
            return 2;
        }
        if (white_level_set && white_level > XRISP_RAW10_MAX_VAL) {
            fprintf(stderr, "error: --white-level %u exceeds 10-bit max (1023)\n", white_level);
            return 2;
        }
        if (white_level_set && black_level > white_level) {
            fprintf(stderr, "error: --black-level %u exceeds --white-level %u\n",
                    black_level, white_level);
            return 2;
        }
    } else if (plain16_align == XRISP_PLAIN16_ALIGN_RAW16) {
        uint32_t eff_bl16 = black_level_set ? black_level : (black_level << 6u);
        if (white_level_set && eff_bl16 > white_level) {
            fprintf(stderr, "error: --black-level %u exceeds --white-level %u for raw16\n",
                    eff_bl16, white_level);
            return 2;
        }
    } else if (white_level_set && black_level > white_level) {
        fprintf(stderr, "error: --black-level %u exceeds --white-level %u\n",
                black_level, white_level);
        return 2;
    }

    diag.stage = XRISP_RAW10_STAGE_VALIDATE;
    diag.cam_id = (uint8_t)cam_id;
    diag.sensor_mode = (int32_t)sensor_mode;
    diag.width = width;
    diag.height = height;
    diag.bayer_order = (uint8_t)bayer;
    diag.hal_fmt = hal_fmt;
    diag.hal_node_id = XRISP_HAL_NODE_FE;
    diag.hal_port_id = (uint16_t)port_id;
    diag.with_ae_link = with_ae_link ? 1u : 0u;
    diag.with_eeprom = with_eeprom ? 1u : 0u;
    diag.capture_intent = (uint8_t)intent;

    rc = read_file_bounded(sm_path, (size_t)XRISP_CBM_REGION_64MB_SIZE, &sm_buf, &sm_len);
    if (rc != 0) {
        diag.err_code = rc;
        if (as_json)
            emit_raw10_json(false, mode_name, "read_sensormodule_failed",
                            "failed to read --sensormodule", &diag, NULL, false);
        fprintf(stderr, "error: read --sensormodule failed: %s (%d)\n", strerror(-rc), rc);
        goto cleanup;
    }

    /* Auto-derive mode geometry & Bayer CFA from slot[7] mode table when not forced via CLI. */
    if (!width_set || !height_set || !bayer_set) {
        xrisp_sensormodule_mode_info_t minfo;
        if (xrisp_sensormodule_parse_mode(sm_buf, sm_len, sensor_mode, &minfo) == 0) {
            if (!width_set)
                width = minfo.width;
            if (!height_set)
                height = minfo.height;
            if (!bayer_set && minfo.cfa_order <= XRISP_BAYER_BGGR)
                bayer = (xrisp_bayer_order_t)minfo.cfa_order;
            diag.width = width;
            diag.height = height;
            diag.bayer_order = (uint8_t)bayer;
        }
    }

    if ((out_prev_pgm || out_prev_ppm)) {
        uint32_t pw = 0u, ph = 0u;
        rc = xrisp_bayer_demosaic_preview_size(width, height, demosaic_scale, &pw, &ph);
        if (rc != 0) {
            diag.err_code = rc;
            if (as_json)
                emit_raw10_json(false, mode_name, "invalid_demosaic_scale",
                                "demosaic preview scale exceeds image dimensions", &diag, NULL, false);
            fprintf(stderr, "error: invalid --demosaic-scale %u for %ux%u\n",
                    demosaic_scale, width, height);
            exit_code = 2;
            goto cleanup;
        }
    }

    rc = read_file_bounded(def_tun_path, (size_t)XRISP_TUNING_SENSOR_MAX_BYTES, &def_buf, &def_len);
    if (rc != 0) {
        diag.err_code = rc;
        if (as_json)
            emit_raw10_json(false, mode_name, "read_default_tuning_failed",
                            "failed to read --default-tuning-bin", &diag, NULL, false);
        fprintf(stderr, "error: read --default-tuning-bin failed: %s (%d)\n", strerror(-rc), rc);
        goto cleanup;
    }
    if (sns_tun_path) {
        rc = read_file_bounded(sns_tun_path, (size_t)XRISP_TUNING_SENSOR_MAX_BYTES, &sns_buf, &sns_len);
        if (rc != 0) {
            diag.err_code = rc;
            if (as_json)
                emit_raw10_json(false, mode_name, "read_sensor_tuning_failed",
                                "failed to read --sensor-tuning-bin", &diag, NULL, false);
            fprintf(stderr, "error: read --sensor-tuning-bin failed: %s (%d)\n", strerror(-rc), rc);
            goto cleanup;
        }
    }
    if (ois_fw_path) {
        rc = read_file_bounded(ois_fw_path, (size_t)XRISP_OIS_FW_MAX_BYTES, &ois_buf, &ois_len);
        if (rc != 0) {
            diag.err_code = rc;
            if (as_json)
                emit_raw10_json(false, mode_name, "read_ois_fw_failed",
                                "failed to read --ois-fw", &diag, NULL, false);
            fprintf(stderr, "error: read --ois-fw failed: %s (%d)\n", strerror(-rc), rc);
            goto cleanup;
        }
    }

    if (xrisp_cdi_raw10_opts_init_for_cam(&opts, (uint8_t)cam_id) != 0)
        xrisp_cdi_raw10_opts_init_default(&opts);
    opts.cam_id = (uint8_t)cam_id;
    opts.bayer_order = (uint8_t)bayer;
    opts.capture_intent = (uint8_t)intent;
    opts.with_ae_link = with_ae_link ? 1u : 0u;
    opts.with_eeprom = with_eeprom ? 1u : 0u;
    opts.power_sensor = power_sensor ? 1u : 0u;
    opts.cam3_bob2_mldo6 = cam3_bob2_mldo6 ? 1u : 0u;
    opts.enable_edr_diag = 1u;
    opts.hal_node_id = XRISP_HAL_NODE_FE;
    opts.plain16_align = plain16_align;
    opts.hal_port_id = (uint16_t)port_id;
    opts.sensor_mode = (int32_t)sensor_mode;
    opts.width = width;
    opts.height = height;
    opts.stride_bytes = stride;
    opts.hal_fmt = hal_fmt;
    opts.req_id = 1ULL;
    opts.fuse_id = fuse_id;
    opts.sensormodule_buf = sm_buf;
    opts.sensormodule_len = sm_len;
    opts.default_tuning_buf = def_buf;
    opts.default_tuning_len = def_len;
    opts.sensor_tuning_buf = sns_buf;
    opts.sensor_tuning_len = sns_len;
    opts.ois_fw_buf = ois_buf;
    opts.ois_fw_len = ois_len;
    opts.edr_dev_path = edr_dev;

    /* Zero-ioctl dry-run / preflight check before touching V4L2 device. */
    rc = xrisp_cdi_step9_prepare_dry_run(&opts, &diag);
    if (rc != 0) {
        const char *ec = classify_raw10_err(&diag, rc);
        if (as_json)
            emit_raw10_json(false, mode_name, ec, "step9 preflight validation failed",
                            &diag, NULL, false);
        fprintf(stderr, "error: step9 preflight failed (%s): %s (%d)\n",
                ec, strerror(-rc), rc);
        goto cleanup;
    }

    if (dry_run) {
        if (as_json) {
            emit_raw10_json(true, mode_name, NULL, NULL, &diag, NULL, false);
        } else {
            printf("CAPTURE-RAW10 DRY-RUN OK cam_id=%u mode=%d ps_mode=%d %ux%u fmt=%u px_stride=%u "
                   "stride=%u bytes=%u bayer=%s pipe=%s ae_link=%u links=%u mss=%ux%uB "
                   "port_b=%u@0x%llx cmd_dma=%u@0x%llx "
                   "fw_meta_sect=%u,%u,%u,%u,%u,%u,%u,%u mpu=%llu default_tun=%u(%uB) "
                   "sensor_tun=%u(%uB) def_reloc=%u/%u sns_reloc=%u/%u\n",
                   (unsigned)diag.cam_id, diag.sensor_mode, diag.pipe_setting_sensor_mode,
                   diag.width, diag.height, diag.hal_fmt, diag.pixel_stride,
                   diag.stride_bytes, diag.frame_bytes,
                   xrisp_bayer_to_string(diag.bayer_order), diag.pipe_name,
                   (unsigned)diag.with_ae_link, (unsigned)diag.link_count,
                   diag.mss_cbp_count, diag.mss_buf_size,
                   (unsigned)diag.port_b_cnt,
                   (unsigned long long)diag.port_b_iova, diag.cmd_dma_cnt,
                   (unsigned long long)diag.cmd_dma_iova,
                   (unsigned)diag.fw_meta_section_index[0], (unsigned)diag.fw_meta_section_index[1],
                   (unsigned)diag.fw_meta_section_index[2], (unsigned)diag.fw_meta_section_index[3],
                   (unsigned)diag.fw_meta_section_index[4], (unsigned)diag.fw_meta_section_index[5],
                   (unsigned)diag.fw_meta_section_index[6], (unsigned)diag.fw_meta_section_index[7],
                   (unsigned long long)diag.mpu_total_bytes,
                   diag.default_tuning_entries, diag.default_tuning_bytes,
                   diag.sensor_tuning_entries, diag.sensor_tuning_bytes,
                   diag.default_tuning_reloc_entries, diag.default_tuning_reloc_ptrs,
                   diag.sensor_tuning_reloc_entries, diag.sensor_tuning_reloc_ptrs);
        }
        exit_code = 0;
        goto cleanup;
    }

    stats = (xrisp_raw10_stats_t *)calloc(1u, sizeof(*stats));
    raw_buf = (uint8_t *)malloc(diag.frame_bytes);
    if (!stats || !raw_buf) {
        rc = -ENOMEM;
        diag.err_code = rc;
        zero_raw10_diag_iovas(&diag);
        if (as_json)
            emit_raw10_json(false, mode_name, "out_of_memory", "allocation failed",
                            &diag, NULL, false);
        fprintf(stderr, "error: out of memory\n");
        goto cleanup;
    }

    if (mock_mode) {
        cli_raw10_mock_ctx_t mctx;
        xrisp_cdi_transport_ops_t mops;
        memset(&mctx, 0, sizeof(mctx));
        mctx.width = diag.width;
        mctx.height = diag.height;
        mctx.stride = diag.stride_bytes;
        mctx.hal_fmt = diag.hal_fmt;
        mctx.pipe_id = 3u;
        mctx.resv_bytes = mock_resv;
        mctx.inter_buf_cnt = mock_inter_bufs;
        mctx.partial_meta_cnt = mock_partial;
        mctx.expected_ee_read_wire = diag.eeprom_read_wire_bytes;
        mctx.expected_ois_fw_wire = diag.ois_fw_wire_bytes;
        mctx.cam_id = diag.cam_id;
        mctx.bayer_order = diag.bayer_order;
        mctx.expected_mode = diag.sensor_mode;
        memset(&mops, 0, sizeof(mops));
        mops.send_ppm = cli_raw10_mock_send;
        mops.recv_ppm = cli_raw10_mock_recv;
        mops.fetch_raw = cli_raw10_mock_fetch_raw;

        rc = xrisp_cdi_open_custom(&mops, &mctx, timeout_ms, XRISP_PPM_WIRE_FIXED, &sess);
        if (rc != 0) {
            diag.stage = XRISP_RAW10_STAGE_OPEN_TRANSPORT;
            diag.err_code = rc;
            zero_raw10_diag_iovas(&diag);
            if (as_json)
                emit_raw10_json(false, mode_name, "open_transport_failed",
                                "open mock session failed", &diag, NULL, false);
            fprintf(stderr, "error: open mock failed: %s (%d)\n", strerror(-rc), rc);
            goto cleanup;
        }
        outcome.capture_rc = xrisp_cdi_capture_raw10_ex(sess, &opts, raw_buf, diag.frame_bytes, &diag, stats);
        outcome.teardown_rc = xrisp_cdi_destroy_detail(sess,
                                                       &outcome.sensor_powerdown_rc,
                                                       &outcome.isp_powerdown_rc);
        if (diag.power_down_rc != 0 && outcome.sensor_powerdown_rc == 0)
            outcome.sensor_powerdown_rc = diag.power_down_rc;
        outcome.capture_ok = (outcome.capture_rc == 0);
        sess = NULL;
    } else {
        struct sigaction sa;
        g_probe_stop_sig = 0;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = probe_signal_handler;
        (void)sigemptyset(&sa.sa_mask);
        if (sigaction(SIGINT, &sa, &old_int) == 0)
            int_installed = true;
        if (sigaction(SIGTERM, &sa, &old_term) == 0)
            term_installed = true;
        if (sigaction(SIGHUP, &sa, &old_hup) == 0)
            hup_installed = true;
        if (!g_atexit_registered) {
            (void)atexit(probe_atexit_cleanup);
            g_atexit_registered = true;
        }
        opts.abort_flag = &g_probe_stop_sig;

        rc = xrisp_cdi_open_v4l2(v4l2_path, XRISP_BOOT_NORMAL, timeout_ms, &sess);
        if (rc != 0) {
            diag.stage = XRISP_RAW10_STAGE_OPEN_TRANSPORT;
            diag.err_code = rc;
            outcome.capture_ok = false;
            outcome.capture_rc = rc;
            if (g_probe_stop_sig != 0)
                diag.interrupted = 1u;
            zero_raw10_diag_iovas(&diag);
            if (as_json)
                emit_raw10_json_outcome(false, mode_name, "open_transport_failed",
                                        "open V4L2 xrisp-manager failed", &diag, NULL, false,
                                        &outcome);
            fprintf(stderr, "error: open %s failed: %s (%d)\n", v4l2_path, strerror(-rc), rc);
            goto cleanup;
        }
        g_atexit_active_sess = sess;
        outcome.capture_rc = xrisp_cdi_capture_raw10_ex(sess, &opts, raw_buf, diag.frame_bytes, &diag, stats);
        outcome.teardown_rc = xrisp_cdi_destroy_detail(sess,
                                                       &outcome.sensor_powerdown_rc,
                                                       &outcome.isp_powerdown_rc);
        if (diag.power_down_rc != 0 && outcome.sensor_powerdown_rc == 0)
            outcome.sensor_powerdown_rc = diag.power_down_rc;
        outcome.capture_ok = (outcome.capture_rc == 0);
        g_atexit_active_sess = NULL;
        sess = NULL;
    }

    {
        int eff_pd_rc = raw10_outcome_eff_pd_rc(&outcome);
        if (outcome.capture_rc != 0) {
            const char *ec = classify_raw10_err(&diag, outcome.capture_rc);
            if (as_json)
                emit_raw10_json_outcome(false, mode_name, ec,
                                        eff_pd_rc != 0
                                            ? "step9 RAW10 capture failed and hardware power-down teardown failed"
                                            : "step9 RAW10 capture failed",
                                        &diag, NULL, false, &outcome);
            fprintf(stderr, "error: capture-raw10 failed at %s (%s): %s (%d)\n",
                    xrisp_raw10_stage_name(diag.stage), ec,
                    strerror(-outcome.capture_rc), outcome.capture_rc);
            if (eff_pd_rc != 0) {
                fprintf(stderr,
                        "error: hardware power-down teardown also failed (sensor=%d isp=%d): %s (%d)\n",
                        outcome.sensor_powerdown_rc, outcome.isp_powerdown_rc,
                        strerror(-eff_pd_rc), eff_pd_rc);
            }
            goto cleanup;
        }
    }
    have_stats = (diag.raw_bytes_read == (size_t)diag.frame_bytes);

    if (out_raw) {
        rc = xrisp_write_file_atomic(out_raw, raw_buf, diag.raw_bytes_read);
        if (rc != 0) {
            int eff_pd_rc = raw10_outcome_eff_pd_rc(&outcome);
            outcome.file_write_rc = rc;
            diag.err_code = rc;
            if (as_json)
                emit_raw10_json_outcome(false, mode_name, "write_raw_failed",
                                        eff_pd_rc != 0
                                            ? "write --out-raw failed and hardware power-down teardown failed"
                                            : "write --out-raw failed",
                                        &diag, stats, have_stats, &outcome);
            fprintf(stderr, "error: write --out-raw failed: %s (%d)\n", strerror(-rc), rc);
            if (eff_pd_rc != 0) {
                fprintf(stderr,
                        "error: hardware power-down teardown also failed (sensor=%d isp=%d): %s (%d)\n",
                        outcome.sensor_powerdown_rc, outcome.isp_powerdown_rc,
                        strerror(-eff_pd_rc), eff_pd_rc);
            }
            goto cleanup;
        }
    }

    if (out_raw16 || out_pgm || out_dng || out_prev_pgm || out_prev_ppm) {
        size_t pix_cnt = (size_t)diag.width * (size_t)diag.height;
        uint8_t sample_bits = 10u;
        uint8_t msb_shift = 0u;
        uint8_t align_ambig = 0u;
        uint16_t maxval = XRISP_RAW10_MAX_VAL;
        uint8_t eff_shift;

        pix_buf = (uint16_t *)malloc(pix_cnt * sizeof(uint16_t));
        if (!pix_buf) {
            rc = -ENOMEM;
            outcome.file_write_rc = rc;
            diag.err_code = rc;
            if (as_json)
                emit_raw10_json_outcome(false, mode_name, "out_of_memory", "pixel buffer OOM",
                                        &diag, stats, have_stats, &outcome);
            fprintf(stderr, "error: out of memory\n");
            goto cleanup;
        }
        rc = xrisp_raw10_unpack_by_hal_fmt_ex(raw_buf, diag.raw_bytes_read, diag.hal_fmt,
                                              plain16_align, diag.width, diag.height,
                                              diag.stride_bytes, pix_buf, pix_cnt,
                                              &sample_bits, &msb_shift, &align_ambig);
        if (rc != 0) {
            outcome.file_write_rc = rc;
            diag.err_code = rc;
            if (as_json)
                emit_raw10_json_outcome(false, mode_name, "unpack_failed", "RAW10 unpack failed",
                                        &diag, stats, have_stats, &outcome);
            fprintf(stderr, "error: RAW10 unpack failed: %s (%d)\n", strerror(-rc), rc);
            goto cleanup;
        }
        if (align_ambig) {
            fprintf(stderr,
                    "warning: Plain16 auto-detect ambiguous (all non-zero pixels <= 1023 & multiple of 64); "
                    "pass --plain16-align msb|lsb to override\n");
        }
        maxval = (sample_bits == 16u) ? 65535u : XRISP_RAW10_MAX_VAL;
        if (sample_bits == 16u && demosaic_shift > 0u && (out_prev_pgm || out_prev_ppm)) {
            fprintf(stderr,
                    "note: full 16-bit samples ignore --demosaic-shift %u (using 0)\n",
                    demosaic_shift);
        }
        eff_shift = (sample_bits == 16u) ? 0u : (uint8_t)demosaic_shift;
        if (out_raw16) {
            rc = xrisp_raw16_write_file(out_raw16, pix_buf, diag.width, diag.height, 0u);
            if (rc != 0) {
                outcome.file_write_rc = rc;
                diag.err_code = rc;
                if (as_json)
                    emit_raw10_json_outcome(false, mode_name, "write_raw16_failed",
                                            "write --out-raw16 failed", &diag, stats, have_stats,
                                            &outcome);
                fprintf(stderr, "error: write --out-raw16 failed: %s (%d)\n", strerror(-rc), rc);
                goto cleanup;
            }
        }
        if (out_pgm) {
            rc = xrisp_pgm16_write_file(out_pgm, pix_buf, diag.width, diag.height, maxval);
            if (rc != 0) {
                outcome.file_write_rc = rc;
                diag.err_code = rc;
                if (as_json)
                    emit_raw10_json_outcome(false, mode_name, "write_pgm_failed",
                                            "write --out-pgm failed", &diag, stats, have_stats,
                                            &outcome);
                fprintf(stderr, "error: write --out-pgm failed: %s (%d)\n", strerror(-rc), rc);
                goto cleanup;
            }
        }
        if (out_dng) {
            xrisp_dng_meta_t dm;
            uint32_t dng_bl = (sample_bits == 16u)
                                  ? (black_level_set ? black_level : (black_level << 6u))
                                  : black_level;
            uint32_t dng_wl = white_level_set ? white_level : (uint32_t)maxval;
            if (dng_wl > (uint32_t)maxval) {
                rc = -EINVAL;
                outcome.file_write_rc = rc;
                diag.err_code = rc;
                if (as_json)
                    emit_raw10_json_outcome(false, mode_name, "write_dng_failed",
                                            "white-level exceeds sample maxval", &diag, stats,
                                            have_stats, &outcome);
                fprintf(stderr, "error: --white-level %u exceeds maxval %u\n",
                        dng_wl, (unsigned)maxval);
                goto cleanup;
            }
            if (dng_bl > dng_wl) {
                rc = -EINVAL;
                outcome.file_write_rc = rc;
                diag.err_code = rc;
                if (as_json)
                    emit_raw10_json_outcome(false, mode_name, "write_dng_failed",
                                            "black-level exceeds sample white-level", &diag, stats,
                                            have_stats, &outcome);
                fprintf(stderr, "error: --black-level %u exceeds white-level %u\n",
                        dng_bl, dng_wl);
                goto cleanup;
            }
            memset(&dm, 0, sizeof(dm));
            dm.width = diag.width;
            dm.height = diag.height;
            dm.raw_bits = (sample_bits == 16u) ? 16u : 10u;
            dm.bayer_order = diag.bayer_order;
            dm.black_level = (uint16_t)dng_bl;
            dm.white_level = (uint16_t)dng_wl;
            dm.model = cam_prof
                           ? ((sample_bits == 16u) ? cam_prof->dng_model_raw16
                                                   : cam_prof->dng_model_raw10)
                           : ((sample_bits == 16u) ? "XRING-O1 RAW16" : "XRING-O1 RAW10");
            rc = xrisp_dng_write_file(out_dng, &dm, pix_buf, pix_cnt);
            if (rc != 0) {
                outcome.file_write_rc = rc;
                diag.err_code = rc;
                if (as_json)
                    emit_raw10_json_outcome(false, mode_name, "write_dng_failed",
                                            "write --out-dng failed", &diag, stats, have_stats,
                                            &outcome);
                fprintf(stderr, "error: write --out-dng failed: %s (%d)\n", strerror(-rc), rc);
                goto cleanup;
            }
        }
        if (out_prev_pgm) {
            rc = xrisp_bayer_demosaic_pgm16_write_file(out_prev_pgm, pix_buf,
                                                       diag.width, diag.height,
                                                       diag.bayer_order, maxval,
                                                       demosaic_scale, eff_shift);
            if (rc != 0) {
                outcome.file_write_rc = rc;
                diag.err_code = rc;
                if (as_json)
                    emit_raw10_json_outcome(false, mode_name, "write_preview_pgm_failed",
                                            "write --out-preview-pgm failed", &diag, stats,
                                            have_stats, &outcome);
                fprintf(stderr, "error: write --out-preview-pgm failed: %s (%d)\n",
                        strerror(-rc), rc);
                goto cleanup;
            }
        }
        if (out_prev_ppm) {
            rc = xrisp_bayer_demosaic_ppm16_write_file(out_prev_ppm, pix_buf,
                                                       diag.width, diag.height,
                                                       diag.bayer_order, maxval,
                                                       demosaic_scale, eff_shift);
            if (rc != 0) {
                outcome.file_write_rc = rc;
                diag.err_code = rc;
                if (as_json)
                    emit_raw10_json_outcome(false, mode_name, "write_preview_ppm_failed",
                                            "write --out-preview-ppm failed", &diag, stats,
                                            have_stats, &outcome);
                fprintf(stderr, "error: write --out-preview-ppm failed: %s (%d)\n",
                        strerror(-rc), rc);
                goto cleanup;
            }
        }
    }

    {
        int eff_pd_rc = raw10_outcome_eff_pd_rc(&outcome);
        if (eff_pd_rc != 0) {
            diag.err_code = eff_pd_rc;
            if (as_json) {
                emit_raw10_json_outcome(false, mode_name, "hardware_powerdown_failed",
                                        "RAW10 capture succeeded but hardware power-down teardown failed",
                                        &diag, stats, have_stats, &outcome);
            }
            fprintf(stderr,
                    "error: RAW10 capture succeeded (bytes=%zu) but hardware power-down teardown failed (sensor=%d isp=%d): %s (%d)\n",
                    diag.raw_bytes_read, outcome.sensor_powerdown_rc, outcome.isp_powerdown_rc,
                    strerror(-eff_pd_rc), eff_pd_rc);
            exit_code = 1;
            goto cleanup;
        }
    }

    if (as_json) {
        emit_raw10_json_outcome(true, mode_name, NULL, NULL, &diag, stats, have_stats, &outcome);
    } else {
        printf("CAPTURE-RAW10 OK mode=%s cam_id=%u smode=%d %ux%u fmt=%u px_stride=%u stride=%u "
               "bytes=%zu bayer=%s ae_link=%u pipe=%u done_pipe=%u partial=%u bits=%u shift=%u "
               "min=%u max=%u mean=%.2f nonzero=%.2f%% entropy=%.3fb sentinel_chg=%.2f%% edr=%s%s\n",
               mode_name, (unsigned)diag.cam_id, diag.sensor_mode, diag.width, diag.height,
               diag.hal_fmt, diag.pixel_stride, diag.stride_bytes, diag.raw_bytes_read,
               xrisp_bayer_to_string(diag.bayer_order), (unsigned)diag.with_ae_link,
               diag.pipe_id, diag.request_done_pipe_id, diag.partial_meta_done_count,
               have_stats ? (unsigned)stats->sample_bits : 10u,
               have_stats ? (unsigned)stats->msb_shift : 0u,
               have_stats ? (unsigned)stats->min_val : 0u,
               have_stats ? (unsigned)stats->max_val : 0u,
               have_stats ? stats->mean : 0.0,
               have_stats ? stats->nonzero_pct : 0.0,
               have_stats ? stats->entropy_bits : 0.0,
               have_stats ? stats->sentinel_changed_pct : 0.0,
               diag.edr_captured ? xrisp_edr_type_name(diag.edr_event.type) : "NONE",
               (have_stats && stats->plain16_align_ambiguous) ? " align_warn=AMBIGUOUS_LSB_VS_MSB" : "");
    }
    exit_code = 0;

cleanup:
    if (sess) {
        int c_pd_rc = 0;
        int c_td_rc = xrisp_cdi_destroy_ex(sess, &c_pd_rc);
        if (v4l2_path != NULL)
            g_atexit_active_sess = NULL;
        if ((c_pd_rc != 0 || c_td_rc != 0) && exit_code == 0) {
            int eff_pd = (c_pd_rc != 0) ? c_pd_rc : c_td_rc;
            fprintf(stderr, "error: hardware power-down teardown failed during cleanup: %s (%d)\n",
                    strerror(-eff_pd), eff_pd);
            exit_code = 1;
        }
    }
    if (int_installed)
        (void)sigaction(SIGINT, &old_int, NULL);
    if (term_installed)
        (void)sigaction(SIGTERM, &old_term, NULL);
    if (hup_installed)
        (void)sigaction(SIGHUP, &old_hup, NULL);
    free(pix_buf);
    free(raw_buf);
    free(stats);
    free(ois_buf);
    free(sns_buf);
    free(def_buf);
    free(sm_buf);
    return exit_code;
}

static int cmd_unpack_raw(int argc, char **argv)
{
    const char *in_path = NULL;
    const char *out_raw16 = NULL;
    const char *out_pgm = NULL;
    const char *out_dng = NULL;
    uint32_t width = 0u, height = 0u, bits = 14u, stride = 0u, shift = 0u;
    bool have_bits = false;
    uint32_t cam_id = 0u;
    bool have_cam = false;
    uint32_t black_level = 0u;
    bool have_black = false;
    uint32_t white_level = 0u;
    bool have_white = false;
    bool have_bayer = false;
    bool unpacked_plain16 = false;
    uint8_t plain16_align = XRISP_PLAIN16_ALIGN_AUTO;
    uint8_t out_sample_bits = 14u;
    uint8_t out_msb_shift = 0u;
    uint8_t align_ambig = 0u;
    xrisp_bayer_order_t bayer = XRISP_BAYER_RGGB;
    const xrisp_camera_raw10_profile_t *uprof = NULL;
    uint8_t *raw_buf = NULL;
    size_t raw_len = 0u;
    uint16_t *pix_buf = NULL;
    size_t pix_count;
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            in_path = argv[++i];
        } else if (strcmp(argv[i], "--width") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 4u, XRISP_RAW_MAX_WIDTH, false, &width) != 0
                || (width % 4u) != 0u) {
                fprintf(stderr, "error: invalid --width\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--height") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 2u, XRISP_RAW_MAX_HEIGHT, false, &height) != 0
                || (height % 2u) != 0u) {
                fprintf(stderr, "error: invalid --height\n");
                return 2;
            }
        } else if ((strcmp(argv[i], "--cam") == 0 || strcmp(argv[i], "--cam-id") == 0)
                   && i + 1 < argc) {
            uint32_t parsed_cam = 0u;
            if (xrisp_parse_u32_strict(argv[++i], 0u, XRISP_ISP_CAM_ID_MAX, false, &parsed_cam) != 0) {
                fprintf(stderr, "error: invalid --cam/--cam-id (0..3)\n");
                return 2;
            }
            if (have_cam && parsed_cam != cam_id) {
                fprintf(stderr, "error: conflicting --cam / --cam-id values (%u vs %u)\n",
                        cam_id, parsed_cam);
                return 2;
            }
            cam_id = parsed_cam;
            have_cam = true;
        } else if (strcmp(argv[i], "--bits") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 10u, 14u, false, &bits) != 0
                || (bits != 10u && bits != 14u)) {
                fprintf(stderr, "error: invalid --bits\n");
                return 2;
            }
            have_bits = true;
        } else if (strcmp(argv[i], "--format") == 0 && i + 1 < argc) {
            const char *fstr = argv[++i];
            if (strcmp(fstr, "packed") == 0 || strcmp(fstr, "raw10") == 0) {
                unpacked_plain16 = false;
            } else if (strcmp(fstr, "unpacked") == 0 || strcmp(fstr, "plain16") == 0) {
                unpacked_plain16 = true;
            } else {
                fprintf(stderr, "error: invalid --format (expected packed|unpacked)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--plain16-align") == 0 && i + 1 < argc) {
            if (parse_plain16_align_str(argv[++i], &plain16_align) != 0) {
                fprintf(stderr, "error: invalid --plain16-align (expected auto|lsb|msb|raw16)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--stride") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 1u, MAX_INPUT_FILE_BYTES, false, &stride) != 0) {
                fprintf(stderr, "error: invalid --stride\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--bayer") == 0 && i + 1 < argc) {
            if (xrisp_bayer_from_string(argv[++i], &bayer) != 0) {
                fprintf(stderr, "error: invalid --bayer\n");
                return 2;
            }
            have_bayer = true;
        } else if (strcmp(argv[i], "--black-level") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, 65535u, false, &black_level) != 0) {
                fprintf(stderr, "error: invalid --black-level\n");
                return 2;
            }
            have_black = true;
        } else if (strcmp(argv[i], "--white-level") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 1u, 65535u, false, &white_level) != 0) {
                fprintf(stderr, "error: invalid --white-level\n");
                return 2;
            }
            have_white = true;
        } else if (strcmp(argv[i], "--shift") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, 6u, false, &shift) != 0) {
                fprintf(stderr, "error: invalid --shift\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--out-raw16") == 0 && i + 1 < argc) {
            out_raw16 = argv[++i];
        } else if (strcmp(argv[i], "--out-pgm") == 0 && i + 1 < argc) {
            out_pgm = argv[++i];
        } else if (strcmp(argv[i], "--out-dng") == 0 && i + 1 < argc) {
            out_dng = argv[++i];
        } else {
            fprintf(stderr, "error: invalid option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!in_path || in_path[0] == '\0' || width == 0u || height == 0u
        || (!out_raw16 && !out_pgm && !out_dng)
        || (out_raw16 && out_raw16[0] == '\0')
        || (out_pgm && out_pgm[0] == '\0')
        || (out_dng && out_dng[0] == '\0')) {
        fprintf(stderr, "error: require non-empty --in, --width, --height, and at least one --out-*\n");
        return 2;
    }
    if (have_cam) {
        const xrisp_sensor_cap_t *ucap = xrisp_sensor_get_cap((uint8_t)cam_id);
        uprof = xrisp_camera_get_raw10_profile((uint8_t)cam_id);
        if (uprof && !have_bayer)
            bayer = (xrisp_bayer_order_t)uprof->default_bayer_order;
        if (!have_bits && ucap)
            bits = ucap->supports_raw14 ? 14u : 10u;
    }
    if (!unpacked_plain16) {
        if (!have_black)
            black_level = (bits == 14u) ? 1024u
                                        : (uprof ? uprof->default_black_level_10b : 64u);
        if (black_level > ((bits == 14u) ? XRISP_RAW14_MAX_VAL : XRISP_RAW10_MAX_VAL)) {
            fprintf(stderr, "error: --black-level exceeds bit depth\n");
            return 2;
        }
        if (have_white && white_level > ((bits == 14u) ? XRISP_RAW14_MAX_VAL : XRISP_RAW10_MAX_VAL)) {
            fprintf(stderr, "error: --white-level exceeds bit depth\n");
            return 2;
        }
        if (have_white && black_level > white_level) {
            fprintf(stderr, "error: --black-level %u exceeds --white-level %u\n",
                    black_level, white_level);
            return 2;
        }
        if (stride != 0u) {
            size_t min_s = 0u;
            rc = (bits == 14u) ? xrisp_raw14_min_stride(width, &min_s)
                               : xrisp_raw10_min_stride(width, &min_s);
            if (rc != 0 || (size_t)stride < min_s) {
                fprintf(stderr, "error: --stride %u < minimum %zu\n", stride, min_s);
                return 2;
            }
        }
    } else {
        uint32_t def_bl10 = uprof ? uprof->default_black_level_10b : 64u;
        if (plain16_align == XRISP_PLAIN16_ALIGN_LSB || plain16_align == XRISP_PLAIN16_ALIGN_MSB) {
            uint32_t eff_bl10 = have_black ? black_level : def_bl10;
            if (eff_bl10 > XRISP_RAW10_MAX_VAL) {
                fprintf(stderr, "error: --black-level %u exceeds 10-bit max (1023)\n", eff_bl10);
                return 2;
            }
            if (have_white && white_level > XRISP_RAW10_MAX_VAL) {
                fprintf(stderr, "error: --white-level %u exceeds 10-bit max (1023)\n", white_level);
                return 2;
            }
            if (have_white && eff_bl10 > white_level) {
                fprintf(stderr, "error: --black-level %u exceeds --white-level %u\n",
                        eff_bl10, white_level);
                return 2;
            }
        } else if (plain16_align == XRISP_PLAIN16_ALIGN_RAW16) {
            uint32_t eff_bl16 = have_black ? black_level : (def_bl10 << 6u);
            if (have_white && eff_bl16 > white_level) {
                fprintf(stderr, "error: --black-level %u exceeds --white-level %u for raw16\n",
                        eff_bl16, white_level);
                return 2;
            }
        } else {
            uint32_t min_bl = have_black ? black_level : def_bl10;
            if (have_white && min_bl > white_level) {
                fprintf(stderr, "error: --black-level %u exceeds --white-level %u\n",
                        min_bl, white_level);
                return 2;
            }
        }
        if (stride != 0u && (size_t)stride < (size_t)width * 2u) {
            fprintf(stderr, "error: --stride %u < plain16 minimum %zu\n",
                    stride, (size_t)width * 2u);
            return 2;
        }
    }

    pix_count = (size_t)width * (size_t)height;
    if (pix_count > XRISP_RAW_MAX_PIXELS) {
        fprintf(stderr, "error: pixel count too large\n");
        return 2;
    }

    rc = read_file_bounded(in_path, MAX_INPUT_FILE_BYTES, &raw_buf, &raw_len);
    if (rc != 0) {
        fprintf(stderr, "error: read '%s' failed: %s (%d)\n", in_path, strerror(-rc), rc);
        return 1;
    }

    pix_buf = (uint16_t *)malloc(pix_count * sizeof(uint16_t));
    if (!pix_buf) {
        free(raw_buf);
        return 1;
    }

    if (unpacked_plain16) {
        rc = xrisp_raw10_unpack_by_hal_fmt_ex(raw_buf, raw_len, XRISP_HAL_FMT_RAW10_UNPACKED,
                                              plain16_align, width, height, stride,
                                              pix_buf, pix_count,
                                              &out_sample_bits, &out_msb_shift, &align_ambig);
        if (rc == 0 && align_ambig) {
            fprintf(stderr,
                    "warning: Plain16 auto-detect ambiguous; pass --plain16-align msb|lsb\n");
        }
    } else {
        out_sample_bits = (uint8_t)bits;
        rc = (bits == 14u)
                 ? xrisp_raw14_unpack(raw_buf, raw_len, width, height, stride, pix_buf, pix_count)
                 : xrisp_raw10_unpack(raw_buf, raw_len, width, height, stride, pix_buf, pix_count);
    }
    if (rc != 0) {
        fprintf(stderr, "error: unpack failed: %s (%d)\n", strerror(-rc), rc);
        goto out;
    }
    {
        uint16_t mv = (out_sample_bits == 16u)
                          ? 65535u
                          : (uint16_t)((out_sample_bits == 14u) ? XRISP_RAW14_MAX_VAL : XRISP_RAW10_MAX_VAL);
        uint32_t def_bl10 = uprof ? uprof->default_black_level_10b : 64u;
        uint32_t eff_bl = have_black ? black_level
                                     : ((out_sample_bits == 16u)
                                            ? (def_bl10 << 6u)
                                            : ((out_sample_bits == 14u) ? 1024u : def_bl10));
        uint8_t eff_shift = (out_sample_bits == 16u) ? 0u : (uint8_t)shift;
        if (out_sample_bits == 16u && shift > 0u && out_raw16) {
            fprintf(stderr, "note: full 16-bit samples ignore --shift %u (using 0)\n", shift);
        }
        if (out_raw16) {
            rc = xrisp_raw16_write_file(out_raw16, pix_buf, width, height, eff_shift);
            if (rc != 0) {
                fprintf(stderr, "error: write raw16 failed: %s (%d)\n", strerror(-rc), rc);
                goto out;
            }
        }
        if (out_pgm) {
            rc = xrisp_pgm16_write_file(out_pgm, pix_buf, width, height, mv);
            if (rc != 0) {
                fprintf(stderr, "error: write pgm failed: %s (%d)\n", strerror(-rc), rc);
                goto out;
            }
        }
        if (out_dng) {
            xrisp_dng_meta_t dm;
            uint32_t eff_wl = have_white ? white_level : (uint32_t)mv;
            if (eff_wl > (uint32_t)mv) {
                fprintf(stderr, "error: --white-level %u exceeds maxval %u\n",
                        eff_wl, (unsigned)mv);
                rc = -EINVAL;
                goto out;
            }
            if (eff_bl > eff_wl) {
                fprintf(stderr, "error: --black-level %u exceeds white-level %u\n",
                        eff_bl, eff_wl);
                rc = -EINVAL;
                goto out;
            }
            memset(&dm, 0, sizeof(dm));
            dm.width = width;
            dm.height = height;
            dm.raw_bits = out_sample_bits;
            dm.bayer_order = (uint8_t)bayer;
            dm.black_level = (uint16_t)eff_bl;
            dm.white_level = (uint16_t)eff_wl;
            if (uprof) {
                dm.model = (out_sample_bits == 16u)
                               ? uprof->dng_model_raw16
                               : ((out_sample_bits == 14u) ? uprof->dng_model_raw14
                                                           : uprof->dng_model_raw10);
            }
            rc = xrisp_dng_write_file(out_dng, &dm, pix_buf, pix_count);
            if (rc != 0) {
                fprintf(stderr, "error: write dng failed: %s (%d)\n", strerror(-rc), rc);
                goto out;
            }
        }
        printf("UNPACK OK %ux%u RAW%u%s\n", width, height, (unsigned)out_sample_bits,
               unpacked_plain16 ? " plain16" : "");
    }

out:
    free(raw_buf);
    free(pix_buf);
    return (rc == 0) ? 0 : 1;
}

static int cmd_build_bypass(int argc, char **argv)
{
    const char *out_path = NULL;
    uint64_t base_iova = 0u;
    uint32_t cam_id = 0u, pipe_id = 0u, width = 4096u, height = 3072u, bits = 14u;
    uint32_t black_level = 1024u, iso = 100u, bypass_mask = XRISP_BYPASS_ALL;
    bool have_bits = false, have_black = false, allow_non_raw14 = false;
    uint64_t exposure_ns = 10000000ULL;
    xrisp_bayer_order_t bayer = XRISP_BAYER_RGGB;
    xrisp_bypass_cfg_t cfg;
    uint8_t slab[XRISP_BYPASS_SLAB_SIZE];
    size_t slen = 0u;
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--base-iova") == 0 && i + 1 < argc) {
            if (xrisp_parse_u64_strict(argv[++i], 8u, UINT64_MAX - XRISP_BYPASS_SLAB_SIZE,
                                       true, &base_iova) != 0 || (base_iova & 7u) != 0u) {
                fprintf(stderr, "error: invalid --base-iova\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
            if (out_path[0] == '\0') {
                fprintf(stderr, "error: empty --out path\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--cam-id") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, XRISP_SENSOR_ID_MAX, false, &cam_id) != 0) {
                fprintf(stderr, "error: invalid --cam-id\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--pipe-id") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, 255u, false, &pipe_id) != 0) {
                fprintf(stderr, "error: invalid --pipe-id\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--width") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 4u, XRISP_RAW_MAX_WIDTH, false, &width) != 0
                || (width % 4u) != 0u) {
                fprintf(stderr, "error: invalid --width\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--height") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 2u, XRISP_RAW_MAX_HEIGHT, false, &height) != 0
                || (height % 2u) != 0u) {
                fprintf(stderr, "error: invalid --height\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--bits") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 10u, 14u, false, &bits) != 0
                || (bits != 10u && bits != 14u)) {
                fprintf(stderr, "error: invalid --bits (expected 14 or 10)\n");
                return 2;
            }
            have_bits = true;
        } else if (strcmp(argv[i], "--bayer") == 0 && i + 1 < argc) {
            if (xrisp_bayer_from_string(argv[++i], &bayer) != 0) {
                fprintf(stderr, "error: invalid --bayer\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--black-level") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 0u, XRISP_RAW14_MAX_VAL, false, &black_level) != 0) {
                fprintf(stderr, "error: invalid --black-level\n");
                return 2;
            }
            have_black = true;
        } else if (strcmp(argv[i], "--exposure-ns") == 0 && i + 1 < argc) {
            if (xrisp_parse_u64_strict(argv[++i], 1u, XRISP_BYPASS_MAX_EXPOSURE_NS, false, &exposure_ns) != 0) {
                fprintf(stderr, "error: invalid --exposure-ns\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--iso") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], XRISP_BYPASS_MIN_ISO, XRISP_BYPASS_MAX_ISO, false, &iso) != 0) {
                fprintf(stderr, "error: invalid --iso\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--bypass-mask") == 0 && i + 1 < argc) {
            if (xrisp_parse_u32_strict(argv[++i], 1u, XRISP_BYPASS_ALL, true, &bypass_mask) != 0) {
                fprintf(stderr, "error: invalid --bypass-mask\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--allow-non-raw14") == 0) {
            allow_non_raw14 = true;
        } else {
            fprintf(stderr, "error: invalid option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (base_iova == 0u || !out_path) {
        fprintf(stderr, "error: --base-iova and --out are required\n");
        return 2;
    }

    xrisp_bypass_cfg_init_default(&cfg, (uint8_t)cam_id);
    if (!have_bits)
        bits = cfg.raw_bits;
    if (!have_black)
        black_level = (bits == 14u) ? 1024u : 64u;
    if (black_level > ((bits == 14u) ? XRISP_RAW14_MAX_VAL : XRISP_RAW10_MAX_VAL)) {
        fprintf(stderr, "error: --black-level exceeds bit depth\n");
        return 2;
    }
    cfg.pipe_id = (uint8_t)pipe_id;
    cfg.raw_bits = (uint8_t)bits;
    cfg.bayer_order = (uint8_t)bayer;
    cfg.allow_non_raw14 = allow_non_raw14 ? 1u : 0u;
    cfg.black_level = (uint16_t)black_level;
    cfg.width = width;
    cfg.height = height;
    cfg.bypass_mask = bypass_mask;
    cfg.exposure_ns = exposure_ns;
    cfg.frame_duration_ns = 0u; /* Derive valid default from exposure_ns */
    cfg.iso = iso;

    rc = xrisp_bypass_build_slab(base_iova, &cfg, slab, sizeof(slab), &slen);
    if (rc != 0) {
        fprintf(stderr, "error: build bypass slab failed: %s (%d)\n", strerror(-rc), rc);
        return 1;
    }
    rc = xrisp_write_file_atomic(out_path, slab, slen);
    if (rc != 0) {
        fprintf(stderr, "error: write slab failed: %s (%d)\n", strerror(-rc), rc);
        return 1;
    }
    printf("BYPASS SLAB OK bytes=%zu base_iova=0x%llx crc32=0x%08x\n",
           slen, (unsigned long long)base_iova, xrisp_get_le32(slab + slen - 4u));
    return 0;
}

static int cmd_inspect_sensormodule(int argc, char **argv)
{
    const char *in_path = NULL;
    bool as_json = false;
    uint8_t *buf = NULL;
    size_t len = 0u;
    xrisp_sensormodule_hdr_t hdr;
    xrisp_sensormodule_meta_t meta;
    bool have_meta = false;
    xrisp_sensormodule_mode_info_t modes[XRISP_SENSORMOD_MAX_MODES];
    uint32_t mode_cnt = 0u;
    bool have_modes = false;
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            in_path = argv[++i];
        } else if (strcmp(argv[i], "--json") == 0) {
            as_json = true;
        } else {
            fprintf(stderr, "error: invalid option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!in_path || in_path[0] == '\0') {
        fprintf(stderr, "error: non-empty --in is required\n");
        return 2;
    }

    rc = read_file_bounded(in_path, MAX_INPUT_FILE_BYTES, &buf, &len);
    if (rc != 0) {
        fprintf(stderr, "error: read '%s' failed: %s (%d)\n", in_path, strerror(-rc), rc);
        return 1;
    }
    rc = xrisp_sensormodule_parse_hdr(buf, len, &hdr);
    if (rc != 0) {
        free(buf);
        fprintf(stderr, "error: invalid sensormodule header: %s (%d)\n", strerror(-rc), rc);
        return 1;
    }
    memset(&meta, 0, sizeof(meta));
    if (xrisp_sensormodule_parse_meta(buf, len, &meta) == 0)
        have_meta = true;
    if (xrisp_sensormodule_list_modes(buf, len, modes, XRISP_SENSORMOD_MAX_MODES, &mode_cnt) == 0)
        have_modes = true;
    free(buf);

    if (as_json) {
        uint32_t s;
        printf("{\"ok\":true,\"size\":%zu,\"present_mask\":%u,\"meta\":[%u,%u,%u,%u],\"slots\":[",
               len, hdr.present_mask, hdr.meta[0], hdr.meta[1], hdr.meta[2], hdr.meta[3]);
        for (s = 0u; s < XRISP_SENSORMOD_SLOT_COUNT; ++s) {
            printf("%s{\"index\":%u,\"name\":\"%s\",\"offset\":%u}",
                   (s == 0u) ? "" : ",", s, xrisp_sensormodule_slot_name(s), hdr.slot_offsets[s]);
        }
        printf("]");
        if (have_meta) {
            printf(",\"cam_id\":%u,\"expected_chip_id\":\"0x%04x\",\"i2c_addr_7bit\":\"0x%02x\","
                   "\"eeprom\":{\"present\":%s,\"raw_bytes\":%u,\"wire_read_bytes\":%u,"
                   "\"alloc_read_bytes\":%u,\"wire_write_bytes\":%u,\"alloc_write_bytes\":%u,"
                   "\"bus_type\":\"%s\",\"bus_id\":%u,\"start_addr\":\"0x%04x\"},"
                   "\"ois\":{\"present\":%s,\"mode\":%u,\"fw_flag\":%u,"
                   "\"fw_required\":%s,\"expected_fw_bytes\":%u}",
                   meta.cam_id, meta.expected_chip_id, meta.i2c_addr_7bit,
                   meta.has_eeprom ? "true" : "false", meta.eeprom_raw_bytes,
                   meta.eeprom_read_wire_bytes, meta.eeprom_read_alloc_bytes,
                   meta.eeprom_write_wire_bytes, meta.eeprom_write_alloc_bytes,
                   meta.has_eeprom ? (meta.eeprom_bus_type == XRISP_BUS_TYPE_I3C ? "i3c" : "i2c")
                                   : "none",
                   meta.eeprom_bus_id, meta.eeprom_start_addr,
                   meta.has_ois ? "true" : "false", meta.ois_mode, meta.ois_fw_flag,
                   meta.ois_fw_required ? "true" : "false", meta.ois_expected_fw_bytes);
        }
        if (have_modes) {
            uint32_t m;
            printf(",\"mode_count\":%u,\"modes\":[", mode_cnt);
            for (m = 0u; m < mode_cnt; ++m) {
                const xrisp_sensormodule_mode_info_t *mi = &modes[m];
                printf("%s{\"mode\":%u,\"width\":%u,\"height\":%u,\"bit_depth\":%u,"
                       "\"mipi_dt\":\"0x%02x\",\"cfa\":%u,\"bayer\":\"%s\","
                       "\"stream_count\":%u,\"vc_count\":%u,\"lanes\":%u,\"fps_milli\":%u}",
                       (m == 0u) ? "" : ",", mi->mode_idx, mi->width, mi->height,
                       mi->bit_depth, mi->mipi_dt, mi->cfa_order,
                       (mi->cfa_order <= XRISP_BAYER_BGGR)
                           ? xrisp_bayer_to_string((uint8_t)mi->cfa_order) : "unknown",
                       mi->stream_count, mi->vc_count, mi->lanes, mi->fps_milli);
            }
            printf("]");
        }
        printf("}\n");
    } else {
        uint32_t s;
        printf("SENSORMODULE OK size=%zu present_mask=0x%02x\n", len, hdr.present_mask);
        for (s = 0u; s < XRISP_SENSORMOD_SLOT_COUNT; ++s) {
            printf("  [%u] %-10s 0x%08x\n", s, xrisp_sensormodule_slot_name(s), hdr.slot_offsets[s]);
        }
        if (have_meta) {
            printf("  meta: cam_id=%u chip_id=0x%04x i2c7=0x%02x eeprom=%u(raw=%u wire=%u alloc=%u %s%u@0x%04x) "
                   "ois=%u(mode=%u fw_req=%u exp_fw=%u)\n",
                   meta.cam_id, meta.expected_chip_id, meta.i2c_addr_7bit,
                   (unsigned)meta.has_eeprom, meta.eeprom_raw_bytes,
                   meta.eeprom_read_wire_bytes, meta.eeprom_read_alloc_bytes,
                   meta.has_eeprom ? (meta.eeprom_bus_type == XRISP_BUS_TYPE_I3C ? "i3c" : "i2c")
                                   : "none",
                   meta.eeprom_bus_id, meta.eeprom_start_addr,
                   (unsigned)meta.has_ois, meta.ois_mode, (unsigned)meta.ois_fw_required,
                   meta.ois_expected_fw_bytes);
        }
        if (have_modes) {
            uint32_t m;
            printf("  modes (%u):\n", mode_cnt);
            for (m = 0u; m < mode_cnt; ++m) {
                const xrisp_sensormodule_mode_info_t *mi = &modes[m];
                printf("    [%2u] %ux%u %ub dt=0x%02x cfa=%s scnt=%u vc=%u lanes=%u fps=%.2f\n",
                       mi->mode_idx, mi->width, mi->height, mi->bit_depth, mi->mipi_dt,
                       (mi->cfa_order <= XRISP_BAYER_BGGR)
                           ? xrisp_bayer_to_string((uint8_t)mi->cfa_order) : "?",
                       mi->stream_count, mi->vc_count, mi->lanes,
                       (double)mi->fps_milli / 1000.0);
            }
        }
    }
    return 0;
}

static int cmd_validate_dng(int argc, char **argv)
{
    const char *in_path = NULL;
    bool as_json = false;
    uint8_t *buf = NULL;
    size_t len = 0u;
    xrisp_dng_summary_t sum;
    int i, rc;

    for (i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            in_path = argv[++i];
        } else if (strcmp(argv[i], "--json") == 0) {
            as_json = true;
        } else {
            fprintf(stderr, "error: invalid option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!in_path || in_path[0] == '\0') {
        fprintf(stderr, "error: non-empty --in is required\n");
        return 2;
    }

    rc = read_file_bounded(in_path, MAX_INPUT_FILE_BYTES, &buf, &len);
    if (rc != 0) {
        fprintf(stderr, "error: read '%s' failed: %s (%d)\n", in_path, strerror(-rc), rc);
        return 1;
    }
    rc = xrisp_dng_validate(buf, len, &sum);
    free(buf);
    if (rc != 0) {
        fprintf(stderr, "error: invalid DNG: %s (%d)\n", strerror(-rc), rc);
        return 1;
    }

    if (as_json) {
        printf("{\"ok\":true,\"width\":%u,\"height\":%u,\"bits_per_sample\":%u,"
               "\"tags\":%u,\"strip_offset\":%u,\"strip_bytes\":%u,"
               "\"black_level\":%u,\"white_level\":%u,"
               "\"cfa_pattern\":[%u,%u,%u,%u],"
               "\"dng_version\":\"%u.%u.%u.%u\"}\n",
               sum.width, sum.height, (unsigned)sum.bits_per_sample,
               (unsigned)sum.tag_count, sum.strip_offset, sum.strip_byte_count,
               sum.black_level, sum.white_level,
               (unsigned)sum.cfa_pattern[0], (unsigned)sum.cfa_pattern[1],
               (unsigned)sum.cfa_pattern[2], (unsigned)sum.cfa_pattern[3],
               (unsigned)sum.dng_version[0], (unsigned)sum.dng_version[1],
               (unsigned)sum.dng_version[2], (unsigned)sum.dng_version[3]);
    } else {
        printf("DNG OK %ux%u bps=%u wl=%u bl=%u cfa=%u,%u,%u,%u tags=%u ver=%u.%u.%u.%u\n",
               sum.width, sum.height, (unsigned)sum.bits_per_sample,
               sum.white_level, sum.black_level,
               (unsigned)sum.cfa_pattern[0], (unsigned)sum.cfa_pattern[1],
               (unsigned)sum.cfa_pattern[2], (unsigned)sum.cfa_pattern[3],
               (unsigned)sum.tag_count,
               (unsigned)sum.dng_version[0], (unsigned)sum.dng_version[1],
               (unsigned)sum.dng_version[2], (unsigned)sum.dng_version[3]);
    }
    return 0;
}

#ifdef XRISP_RAW_CTL_EMBED_TEST
int xrisp_raw_ctl_main_entry(int argc, char **argv)
#else
static int xrisp_raw_ctl_main_entry(int argc, char **argv)
#endif
{
    if (argc < 2) {
        print_usage(stderr);
        return 2;
    }
    if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0) {
        printf("xrisp-raw-ctl %s\n", XRISP_CDI_VERSION_STR);
        return 0;
    }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage(stdout);
        return 0;
    }
    if (strcmp(argv[1], "list-opcodes") == 0)
        return cmd_list_opcodes(argc - 2, argv + 2);
    if (strcmp(argv[1], "probe") == 0)
        return cmd_probe(argc - 2, argv + 2);
    if (strcmp(argv[1], "capture") == 0)
        return cmd_capture(argc - 2, argv + 2);
    if (strcmp(argv[1], "capture-raw10") == 0)
        return cmd_capture_raw10(argc - 2, argv + 2);
    if (strcmp(argv[1], "unpack-raw") == 0)
        return cmd_unpack_raw(argc - 2, argv + 2);
    if (strcmp(argv[1], "build-bypass") == 0)
        return cmd_build_bypass(argc - 2, argv + 2);
    if (strcmp(argv[1], "inspect-sensormodule") == 0)
        return cmd_inspect_sensormodule(argc - 2, argv + 2);
    if (strcmp(argv[1], "validate-dng") == 0)
        return cmd_validate_dng(argc - 2, argv + 2);

    fprintf(stderr, "error: unknown subcommand '%s'\n", argv[1]);
    print_usage(stderr);
    return 2;
}

#ifndef XRISP_RAW_CTL_EMBED_TEST
int main(int argc, char **argv)
{
    return xrisp_raw_ctl_main_entry(argc, argv);
}
#endif
