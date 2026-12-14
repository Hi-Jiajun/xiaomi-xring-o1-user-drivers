/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * test_b4_mock_worker.c - Minimal unsanitized VPMN v0x00010021 producer used
 * by host multi-mode (O2/ASan/TSan) B4 launcher tests under live seccomp + Landlock.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void wr_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

int main(int argc, char **argv)
{
    const char *out_path = (argc > 1 && argv[1][0] != '\0') ? argv[1] : getenv("XRING_AOT_OUTPUT_PATH");
    const char *net_name = (argc > 2 && argv[2][0] != '\0') ? argv[2] : "b4_mock_v2_net";
    uint32_t hdr = 0x3b8u;
    uint32_t in_off = hdr;
    uint32_t out_off = in_off + 116u;
    uint32_t lay_off = out_off + 116u;
    uint32_t op_off = lay_off + 76u;
    uint32_t lcd_off = op_off + 32u;
    size_t total = (size_t)lcd_off + 64u;
    uint8_t *buf;
    size_t nlen;
    size_t written = 0u;
    int fd;

    if (!out_path || out_path[0] == '\0')
        return 2;

    buf = (uint8_t *)calloc(1u, total);
    if (!buf)
        return 3;

    wr_le32(buf + 0x000u, 0x4E4D5056u); /* "VPMN" */
    wr_le32(buf + 0x004u, 0x00010021u);
    wr_le32(buf + 0x008u, 0x1000002Bu);
    nlen = strlen(net_name);
    if (nlen > 63u)
        nlen = 63u;
    memcpy(buf + 0x00Cu, net_name, nlen);
    wr_le32(buf + 0x04Cu, 1u);
    wr_le32(buf + 0x050u, 1u);
    wr_le32(buf + 0x054u, 1u);
    wr_le32(buf + 0x058u, 1u);
    wr_le32(buf + 0x060u, 1u);
    wr_le32(buf + 0x15Cu, 4096u);
    wr_le32(buf + 0x160u, 64u);
    wr_le32(buf + 0x174u, 65536u);

    wr_le32(buf + 0x178u + 0u * 8u, in_off);
    wr_le32(buf + 0x178u + 0u * 8u + 4u, 116u);
    wr_le32(buf + 0x178u + 1u * 8u, out_off);
    wr_le32(buf + 0x178u + 1u * 8u + 4u, 116u);
    wr_le32(buf + 0x178u + 2u * 8u, lay_off);
    wr_le32(buf + 0x178u + 2u * 8u + 4u, 76u);
    wr_le32(buf + 0x178u + 3u * 8u, op_off);
    wr_le32(buf + 0x178u + 3u * 8u + 4u, 32u);
    wr_le32(buf + 0x178u + 5u * 8u, lcd_off);
    wr_le32(buf + 0x178u + 5u * 8u + 4u, 64u);

    wr_le32(buf + in_off + 0x00u, 4u);
    wr_le32(buf + in_off + 0x04u, 16u);
    wr_le32(buf + in_off + 0x08u, 16u);
    wr_le32(buf + in_off + 0x0Cu, 4u);
    wr_le32(buf + in_off + 0x10u, 1u);
    wr_le32(buf + in_off + 0x1Cu, 1u);
    wr_le32(buf + in_off + 0x2Cu, 0x3F800000u);
    memcpy(buf + in_off + 0x34u, "in0", 3u);

    wr_le32(buf + out_off + 0x00u, 4u);
    wr_le32(buf + out_off + 0x04u, 16u);
    wr_le32(buf + out_off + 0x08u, 16u);
    wr_le32(buf + out_off + 0x0Cu, 4u);
    wr_le32(buf + out_off + 0x10u, 1u);
    wr_le32(buf + out_off + 0x1Cu, 1u);
    wr_le32(buf + out_off + 0x2Cu, 0x3F800000u);
    memcpy(buf + out_off + 0x34u, "out0", 4u);

    buf[lcd_off] = 0x5Au;

    fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        free(buf);
        return 4;
    }
    while (written < total) {
        ssize_t w = write(fd, buf + written, total - written);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            free(buf);
            return 5;
        }
        if (w == 0) {
            close(fd);
            free(buf);
            return 6;
        }
        written += (size_t)w;
    }
    if (close(fd) != 0) {
        free(buf);
        return 7;
    }
    free(buf);
    return 0;
}
