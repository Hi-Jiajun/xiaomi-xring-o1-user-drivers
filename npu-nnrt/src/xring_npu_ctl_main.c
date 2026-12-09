/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_npu_ctl_main.c - Standalone PIE CLI for libxring_npu_nnrt.
 * Subcommands: nbg-inspect, nbg-validate, nbg-synth, device-info, run-mock,
 *              run-hw, link-nbg, nnrt-caps, sandbox-check, selftest (--self-test).
 * Exit codes: 0 = pass, 1 = runtime/validation failure, 2 = CLI usage error.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_npu.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static void print_json_str(const char *s)
{
    const unsigned char *p = (const unsigned char *)(s ? s : "");

    putchar('"');
    for (; *p != '\0'; p++) {
        switch (*p) {
        case '"':  fputs("\\\"", stdout); break;
        case '\\': fputs("\\\\", stdout); break;
        case '\b': fputs("\\b", stdout);  break;
        case '\f': fputs("\\f", stdout);  break;
        case '\n': fputs("\\n", stdout);  break;
        case '\r': fputs("\\r", stdout);  break;
        case '\t': fputs("\\t", stdout);  break;
        default:
            if (*p < 0x20u || *p == 0x7Fu)
                printf("\\u%04x", (unsigned int)*p);
            else
                putchar((int)*p);
            break;
        }
    }
    putchar('"');
}

static int parse_u32_strict(const char *s, int base, uint32_t *out)
{
    char *endp = NULL;
    unsigned long long v;

    if (!s || s[0] == '\0' || !out)
        return -EINVAL;
    if (s[0] == '-' || s[0] == '+' || (unsigned char)s[0] <= 0x20u)
        return -EINVAL;
    errno = 0;
    v = strtoull(s, &endp, base);
    if (errno != 0 || !endp || *endp != '\0' || v > UINT32_MAX)
        return -EINVAL;
    *out = (uint32_t)v;
    return 0;
}

static int parse_i32_strict(const char *s, int32_t *out)
{
    char *endp = NULL;
    long long v;

    if (!s || s[0] == '\0' || !out)
        return -EINVAL;
    if (!((s[0] >= '0' && s[0] <= '9') ||
          (s[0] == '-' && s[1] >= '0' && s[1] <= '9')))
        return -EINVAL;
    errno = 0;
    v = strtoll(s, &endp, 10);
    if (errno != 0 || !endp || *endp != '\0' || v < INT32_MIN || v > INT32_MAX)
        return -EINVAL;
    *out = (int32_t)v;
    return 0;
}

static int parse_pos_f32_bits(const char *s, uint32_t *out_bits)
{
    char *endp = NULL;
    const char *p;
    bool has_digit = false;
    float f;
    uint32_t bits = 0u;

    if (!s || s[0] == '\0' || !out_bits)
        return -EINVAL;
    /* Strict positive ASCII decimal float syntax (reject '+', '-', whitespace, 0x, nan, inf) */
    p = s;
    while (*p >= '0' && *p <= '9') {
        has_digit = true;
        ++p;
    }
    if (*p == '.') {
        ++p;
        while (*p >= '0' && *p <= '9') {
            has_digit = true;
            ++p;
        }
    }
    if (!has_digit)
        return -EINVAL;
    if (*p == 'e' || *p == 'E') {
        ++p;
        if (*p == '+' || *p == '-')
            ++p;
        if (*p < '0' || *p > '9')
            return -EINVAL;
        while (*p >= '0' && *p <= '9')
            ++p;
    }
    if (*p != '\0')
        return -EINVAL;
    errno = 0;
    f = strtof(s, &endp);
    if (errno != 0 || !endp || *endp != '\0')
        return -EINVAL;
    memcpy(&bits, &f, sizeof(bits));
    if (!xring_npu_f32_bits_is_pos_finite(bits))
        return -EINVAL;
    *out_bits = bits;
    return 0;
}

static int parse_dims_csv(const char *csv, uint32_t dims[XRING_NPU_NBG_MAX_DIMS],
                          uint32_t *out_cnt)
{
    const char *p = csv;
    uint32_t cnt = 0u;

    if (!csv || csv[0] == '\0')
        return -EINVAL;
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        char tok[32];
        size_t tlen = comma ? (size_t)(comma - p) : strlen(p);
        uint32_t val = 0u;

        if (cnt >= XRING_NPU_NBG_MAX_DIMS || tlen == 0u || tlen >= sizeof(tok))
            return -EINVAL;
        memcpy(tok, p, tlen);
        tok[tlen] = '\0';
        if (parse_u32_strict(tok, 10, &val) != 0 || val == 0u)
            return -EINVAL;
        dims[cnt++] = val;
        if (!comma)
            break;
        p = comma + 1;
        if (*p == '\0')
            return -EINVAL;
    }
    *out_cnt = cnt;
    return (cnt > 0u) ? 0 : -EINVAL;
}

static int parse_perf_name(const char *s, enum xring_npu_perf_level *out)
{
    if (!s || !out)
        return -EINVAL;
    if (strcmp(s, "idle") == 0)     { *out = XRING_NPU_PERF_IDLE; return 0; }
    if (strcmp(s, "low") == 0)      { *out = XRING_NPU_PERF_LOW; return 0; }
    if (strcmp(s, "balanced") == 0) { *out = XRING_NPU_PERF_BALANCED; return 0; }
    if (strcmp(s, "medium") == 0)   { *out = XRING_NPU_PERF_BALANCED; return 0; }
    if (strcmp(s, "high") == 0)     { *out = XRING_NPU_PERF_HIGH; return 0; }
    if (strcmp(s, "max") == 0)      { *out = XRING_NPU_PERF_MAX; return 0; }
    if (strcmp(s, "extreme") == 0)  { *out = XRING_NPU_PERF_MAX; return 0; }
    return -EINVAL;
}

static enum xring_npu_nnrt_perf_mode perf_level_to_nnrt_mode(enum xring_npu_perf_level lvl)
{
    switch (lvl) {
    case XRING_NPU_PERF_LOW:      return XRING_NPU_NNRT_PERF_LOW;
    case XRING_NPU_PERF_BALANCED: return XRING_NPU_NNRT_PERF_MEDIUM;
    case XRING_NPU_PERF_HIGH:     return XRING_NPU_NNRT_PERF_HIGH;
    case XRING_NPU_PERF_MAX:      return XRING_NPU_NNRT_PERF_EXTREME;
    case XRING_NPU_PERF_IDLE:
    default:                      return XRING_NPU_NNRT_PERF_NONE;
    }
}

static void print_usage(void)
{
    fputs(
        "Usage: xring-npu-ctl <command> [options]\n"
        "Commands:\n"
        "  nbg-inspect <file> [--allow-any-target] [--allow-gaps] [--json]\n"
        "  nbg-validate <file> [--require-integrity] [--crc32 <hex>] [--sha256 <64hex>]\n"
        "                      [--allow-any-target] [--allow-gaps] [--json]\n"
        "  nbg-synth --out <file> [--name <str>] [--cores <1..6>] [--vip-sram <bytes>]\n"
        "                         [--pool-size <bytes>] [--inputs <1..64>] [--outputs <1..64>]\n"
        "                         [--dims <d0,d1,...>] [--format <fmt>] [--quant <qfmt>]\n"
        "                         [--scale <f32>] [--zp <i32>] [--cmd-bytes <n>]\n"
        "                         [--no-crc] [--json]\n"
        "  device-info [--mock] [--dev-root <dir>] [--sysfs-root <dir>] [--json]\n"
        "  run-mock [--nbg <file>] [--perf <idle|low|balanced|high|max>] [--cores <1..6>]\n"
        "           [--inputs <1..8>] [--outputs <1..8>] [--overlap-test] [--cancel-test]\n"
        "           [--json]\n"
        "  run-hw --model <nb> [--cmd-bundle <bundle>] --in <in0.bin> [--in <in1.bin> ...]\n"
        "         --out <out0.bin> [--out <out1.bin> ...] [--perf <1..4>] [--mock]\n"
        "         [--dev-root <dir>] [--json]\n"
        "         (omitting --cmd-bundle auto-links bare executable VPMN .nb in independent)\n"
        "  link-nbg --model <bare.nb> --out-bundle <xncb> [--cmd-vip-da <hex>] [--cmd-mcu-va <hex>]\n"
        "           [--init-vip-da <hex>] [--init-mcu-va <hex>] [--chdr-vip-da <hex>]\n"
        "           [--coeff-vip-da <hex>] [--pool-vip-da <hex>] [--ppu-vip-da <hex>]\n"
        "           [--coeff-base-rel] [--dump-dir <dir>] [--json]\n"
        "  nnrt-caps [--op-id <id>] [--json]\n"
        "  sandbox-check --compiler <path> --input <path> --output <path> --work-dir <path>\n"
        "                [--uid <n>] [--gid <n>] [--timeout <sec>] [--mem-mib <n> (default 16384, max 65536)]\n"
        "                [--allow-dev] [--allow-net] [--check-symlinks] [--json]\n"
        "  selftest [--json]  (alias: --self-test)\n"
        "  --version | -V\n"
        "  --help | -h\n",
        stdout);
}

static void print_tensor_json(const struct xring_npu_tensor_info *t)
{
    uint32_t d;

    fputs("{\"name\":", stdout);
    print_json_str(t->name);
    printf(",\"dim_count\":%u,\"dims\":[", t->dim_count);
    for (d = 0u; d < t->dim_count; d++)
        printf("%s%u", (d > 0u) ? "," : "", t->dims[d]);
    printf("],\"format\":\"%s\",\"quant\":\"%s\",\"zero_point\":%d,\"affine_zero_point\":%d,"
           "\"scale_bits\":\"0x%08x\",\"elements\":%llu,\"bytes\":%llu}",
           xring_npu_format_name(t->format),
           xring_npu_quant_name(t->quant_format),
           t->zero_point_or_fl,
           t->affine_zero_point,
           t->scale_f32_bits,
           (unsigned long long)t->element_count,
           (unsigned long long)t->byte_size);
}

static void print_nbg_info(const char *cmd, const char *path,
                           const struct xring_npu_nbg_info *info, bool json)
{
    char sha_hex[65];
    uint32_t i;

    (void)xring_npu_hex_encode(info->file_sha256, 32u, sha_hex, sizeof(sha_hex));
    if (json) {
        printf("{\"command\":\"%s\",\"valid\":true,\"path\":", cmd);
        print_json_str(path);
        printf(",\"file_size\":%llu,\"version\":\"0x%08x\",\"hw_target\":\"0x%08x\","
               "\"network_name\":",
               (unsigned long long)info->file_size, info->version, info->hw_target);
        print_json_str(info->network_name);
        printf(",\"core_count\":%u,\"layer_count\":%u,\"operation_count\":%u,"
               "\"input_count\":%u,\"output_count\":%u,\"pool_size\":%u,"
               "\"pool_align\":%u,\"axi_sram_size\":%u,\"vip_sram_size\":%u,"
               "\"vip_sram_quota_bytes\":%u,\"non_empty_sections\":%u,"
               "\"covered_bytes\":%llu,\"has_xcrc\":%s,\"xcrc32\":\"0x%08x\","
               "\"file_crc32\":\"0x%08x\",\"sha256\":\"%s\",\"inputs\":[",
               info->core_count, info->layer_count, info->operation_count,
               info->input_count, info->output_count, info->pool_size,
               info->pool_align, info->axi_sram_size, info->vip_sram_size,
               info->vip_sram_quota_bytes, info->non_empty_sections,
               (unsigned long long)info->covered_bytes,
               info->has_xcrc ? "true" : "false",
               info->xcrc_stored, info->file_crc32, sha_hex);
        for (i = 0u; i < info->input_count; i++) {
            if (i > 0u) putchar(',');
            print_tensor_json(&info->inputs[i]);
        }
        fputs("],\"outputs\":[", stdout);
        for (i = 0u; i < info->output_count; i++) {
            if (i > 0u) putchar(',');
            print_tensor_json(&info->outputs[i]);
        }
        puts("]}");
    } else {
        printf("nbg=%s valid=1 size=%llu ver=0x%08x target=0x%08x name=%s "
               "cores=%u layers=%u ops=%u in=%u out=%u vip_sram=%u/%u pool=%u "
               "xcrc=%s crc32=0x%08x sha256=%s\n",
               path, (unsigned long long)info->file_size,
               info->version, info->hw_target, info->network_name,
               info->core_count, info->layer_count, info->operation_count,
               info->input_count, info->output_count,
               info->vip_sram_size, info->vip_sram_quota_bytes, info->pool_size,
               info->has_xcrc ? "present" : "none",
               info->file_crc32, sha_hex);
    }
}

static void print_err_json(const char *cmd, int rc, const char *detail)
{
    printf("{\"command\":\"%s\",\"valid\":false,\"passed\":false,\"error\":%d,\"message\":",
           cmd, rc);
    print_json_str(detail ? detail : xring_npu_strerror(rc));
    puts("}");
}

static int cmd_nbg_check(const char *cmd, bool is_validate, int argc, char **argv)
{
    const char *path = NULL;
    struct xring_npu_nbg_parse_opts opts;
    struct xring_npu_nbg_info info;
    uint8_t *buf = NULL;
    size_t len = 0u;
    bool json = false;
    int i;
    int rc;

    memset(&opts, 0, sizeof(opts));
    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json = true;
        } else if (strcmp(argv[i], "--allow-any-target") == 0) {
            opts.flags |= XRING_NPU_NBG_F_ALLOW_ANY_TARGET;
        } else if (strcmp(argv[i], "--allow-gaps") == 0) {
            opts.flags |= XRING_NPU_NBG_F_ALLOW_GAPS;
        } else if (is_validate && strcmp(argv[i], "--require-integrity") == 0) {
            opts.flags |= XRING_NPU_NBG_F_REQUIRE_INTEGRITY;
        } else if (is_validate && strcmp(argv[i], "--crc32") == 0) {
            if (i + 1 >= argc) return 2;
            if (parse_u32_strict(argv[++i], 16, &opts.expected_crc32) != 0)
                return 2;
            opts.flags |= XRING_NPU_NBG_F_CHECK_CRC32;
        } else if (is_validate && strcmp(argv[i], "--sha256") == 0) {
            if (i + 1 >= argc) return 2;
            if (xring_npu_hex_decode(argv[++i], opts.expected_sha256, 32u) != 0)
                return 2;
            opts.flags |= XRING_NPU_NBG_F_CHECK_SHA256;
        } else if (argv[i][0] == '-') {
            return 2;
        } else if (!path) {
            path = argv[i];
        } else {
            return 2;
        }
    }
    if (!path)
        return 2;

    rc = xring_npu_read_file_bounded(path, XRING_NPU_NBG_MAX_FILE_BYTES, &buf, &len);
    if (rc != 0) {
        if (json) print_err_json(cmd, rc, xring_npu_strerror(rc));
        else fprintf(stderr, "%s: read failed (%d: %s)\n", cmd, rc, xring_npu_strerror(rc));
        return 1;
    }

    rc = xring_npu_nbg_parse(buf, len, &opts, &info);
    xring_npu_free(buf);
    if (rc != 0) {
        if (json) print_err_json(cmd, rc, xring_npu_strerror(rc));
        else fprintf(stderr, "%s: validation failed (%d: %s)\n", cmd, rc, xring_npu_strerror(rc));
        return 1;
    }

    print_nbg_info(cmd, path, &info, json);
    return 0;
}

static int cmd_nbg_synth(int argc, char **argv)
{
    const char *out_path = NULL;
    const char *name = "xring_synth_net";
    uint32_t cores = 1u;
    uint32_t vip_sram = 65536u;
    uint32_t pool_size = 16384u;
    uint32_t n_in = 1u;
    uint32_t n_out = 1u;
    uint32_t cmd_bytes = 64u;
    uint32_t dims[XRING_NPU_NBG_MAX_DIMS] = { 1u, 3u, 16u, 16u, 1u, 1u };
    uint32_t dim_count = 4u;
    enum xring_npu_tensor_format fmt = XRING_NPU_FMT_UINT8;
    enum xring_npu_quant_format qfmt = XRING_NPU_QUANT_AFFINE_ASYM;
    uint32_t scale_bits = 0x3B808081u; /* ~1/255 default for affine */
    bool has_scale = false;
    int32_t zp = 0;
    bool embed_xcrc = true;
    bool json = false;
    struct xring_npu_nbg_synth_tensor ins[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_nbg_synth_tensor outs[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_nbg_synth_spec spec;
    struct xring_npu_nbg_info info;
    uint8_t *buf = NULL;
    size_t len = 0u;
    uint32_t k;
    int i, rc;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json = true;
        } else if (strcmp(argv[i], "--no-crc") == 0) {
            embed_xcrc = false;
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            name = argv[++i];
        } else if (strcmp(argv[i], "--cores") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 10, &cores) != 0) return 2;
        } else if (strcmp(argv[i], "--vip-sram") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 0, &vip_sram) != 0) return 2;
        } else if (strcmp(argv[i], "--pool-size") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 0, &pool_size) != 0) return 2;
        } else if (strcmp(argv[i], "--inputs") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 10, &n_in) != 0) return 2;
        } else if (strcmp(argv[i], "--outputs") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 10, &n_out) != 0) return 2;
        } else if (strcmp(argv[i], "--cmd-bytes") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 0, &cmd_bytes) != 0) return 2;
        } else if (strcmp(argv[i], "--dims") == 0 && i + 1 < argc) {
            if (parse_dims_csv(argv[++i], dims, &dim_count) != 0) return 2;
        } else if (strcmp(argv[i], "--format") == 0 && i + 1 < argc) {
            if (xring_npu_format_from_name(argv[++i], &fmt) != 0) return 2;
        } else if (strcmp(argv[i], "--quant") == 0 && i + 1 < argc) {
            if (xring_npu_quant_from_name(argv[++i], &qfmt) != 0) return 2;
        } else if (strcmp(argv[i], "--scale") == 0 && i + 1 < argc) {
            if (parse_pos_f32_bits(argv[++i], &scale_bits) != 0) return 2;
            has_scale = true;
        } else if (strcmp(argv[i], "--zp") == 0 && i + 1 < argc) {
            if (parse_i32_strict(argv[++i], &zp) != 0) return 2;
        } else {
            return 2;
        }
    }
    if (!out_path || !name || name[0] == '\0' ||
        cores == 0u || cores > XRING_NPU_CORE_COUNT ||
        pool_size == 0u || cmd_bytes == 0u || (cmd_bytes & 3u) != 0u ||
        n_in == 0u || n_in > XRING_NPU_NBG_MAX_TENSORS ||
        n_out == 0u || n_out > XRING_NPU_NBG_MAX_TENSORS)
        return 2;
    if (qfmt == XRING_NPU_QUANT_NONE && (has_scale || zp != 0))
        return 2;

    {
        uint32_t eff_scale = (qfmt == XRING_NPU_QUANT_AFFINE_ASYM || has_scale) ? scale_bits : 0u;
        memset(ins, 0, sizeof(ins));
        memset(outs, 0, sizeof(outs));
        for (k = 0u; k < n_in; k++) {
            ins[k].dim_count = dim_count;
            memcpy(ins[k].dims, dims, sizeof(dims));
            ins[k].format = fmt;
            ins[k].quant_format = qfmt;
            ins[k].zero_point_or_fl = zp;
            ins[k].scale_f32_bits = eff_scale;
        }
        for (k = 0u; k < n_out; k++) {
            outs[k].dim_count = dim_count;
            memcpy(outs[k].dims, dims, sizeof(dims));
            outs[k].format = fmt;
            outs[k].quant_format = qfmt;
            outs[k].zero_point_or_fl = zp;
            outs[k].scale_f32_bits = eff_scale;
        }
    }

    memset(&spec, 0, sizeof(spec));
    spec.network_name = name;
    spec.hw_target = XRING_NPU_NBG_HW_TARGET_O1;
    spec.core_count = cores;
    spec.vip_sram_size = vip_sram;
    spec.pool_size = pool_size;
    spec.pool_align = 64u;
    spec.layer_count = 1u;
    spec.op_count = 1u;
    spec.input_count = n_in;
    spec.output_count = n_out;
    spec.inputs = ins;
    spec.outputs = outs;
    spec.cmd_payload_bytes = cmd_bytes;
    spec.embed_xcrc = embed_xcrc;

    rc = xring_npu_nbg_synth(&spec, &buf, &len);
    if (rc != 0) {
        if (json) print_err_json("nbg-synth", rc, xring_npu_strerror(rc));
        else fprintf(stderr, "nbg-synth: failed (%d: %s)\n", rc, xring_npu_strerror(rc));
        return 1;
    }

    rc = xring_npu_nbg_parse(buf, len, NULL, &info);
    if (rc == 0)
        rc = xring_npu_write_file_atomic(out_path, buf, len);
    xring_npu_free(buf);
    if (rc != 0) {
        if (json) print_err_json("nbg-synth", rc, xring_npu_strerror(rc));
        else fprintf(stderr, "nbg-synth: write failed (%d: %s)\n", rc, xring_npu_strerror(rc));
        return 1;
    }

    print_nbg_info("nbg-synth", out_path, &info, json);
    return 0;
}

static int cmd_device_info(int argc, char **argv)
{
    bool use_mock = false;
    bool json = false;
    const char *dev_root = "/dev";
    const char *sysfs_root = NULL;
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops mops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_device_info info;
    int i, rc;
    int power_rc = 0;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--mock") == 0) use_mock = true;
        else if (strcmp(argv[i], "--json") == 0) json = true;
        else if (strcmp(argv[i], "--dev-root") == 0 && i + 1 < argc) dev_root = argv[++i];
        else if (strcmp(argv[i], "--sysfs-root") == 0 && i + 1 < argc) sysfs_root = argv[++i];
        else return 2;
    }

    memset(&scfg, 0, sizeof(scfg));
    scfg.dev_root = dev_root;
    scfg.sysfs_devfreq_dir = sysfs_root;

    if (sysfs_root) {
        rc = xring_npu_read_sysfs_devfreq(sysfs_root, NULL, NULL, NULL);
        if (rc != 0) {
            if (json) print_err_json("device-info", rc, xring_npu_strerror(rc));
            else fprintf(stderr, "device-info: sysfs probe failed (%d: %s)\n", rc, xring_npu_strerror(rc));
            return 1;
        }
    }

    if (use_mock) {
        rc = xring_npu_mock_dev_init(&mock);
        if (rc != 0) {
            if (json) print_err_json("device-info", rc, xring_npu_strerror(rc));
            else fprintf(stderr, "device-info: mock init failed (%d: %s)\n", rc, xring_npu_strerror(rc));
            return 1;
        }
        xring_npu_mock_dev_ops(&mock, &mops);
        scfg.ops = &mops;
    }

    rc = xring_npu_session_create(&scfg, &sess);
    if (rc != 0) {
        if (use_mock) xring_npu_mock_dev_destroy(&mock);
        if (json) print_err_json("device-info", rc, xring_npu_strerror(rc));
        else fprintf(stderr, "device-info: session create failed (%d: %s)\n", rc, xring_npu_strerror(rc));
        return 1;
    }
    if (use_mock)
        power_rc = xring_npu_session_power_up(sess);

    rc = xring_npu_session_probe_info(sess, &info);
    (void)xring_npu_session_destroy(sess);
    if (use_mock)
        xring_npu_mock_dev_destroy(&mock);
    if (rc != 0 || power_rc != 0) {
        int err = (power_rc != 0) ? power_rc : rc;
        if (json) print_err_json("device-info", err, xring_npu_strerror(err));
        else fprintf(stderr, "device-info: probe failed (%d: %s)\n", err, xring_npu_strerror(err));
        return 1;
    }

    if (json) {
        printf("{\"command\":\"device-info\",\"mock\":%s,\"chip_id\":\"0x%04x\","
               "\"chip_version\":\"0x%04x\",\"product_id\":\"0x%08x\","
               "\"customer_id\":\"0x%08x\",\"core_count\":%u,\"peak_tops_int8\":%u,"
               "\"vip_sram_total_bytes\":%u,\"vip_sram_per_core\":[%u,%u,%u,%u,%u,%u],"
               "\"axi_sram_bytes\":%u,\"ocm_total_bytes\":%u,"
               "\"ocm_dpu_carveout_bytes\":%u,\"ocm_usable_bytes\":%u,"
               "\"dev_open_mask\":\"0x%x\",\"powered_on\":%s,\"temp_mc\":%d,"
               "\"heap_idr\":%d,\"sysfs_cur_freq_hz\":%u,\"sysfs_min_freq_hz\":%u,"
               "\"sysfs_max_freq_hz\":%u,\"opp_hz\":[%u,%u,%u,%u,%u]}\n",
               use_mock ? "true" : "false",
               info.chip_id, info.chip_version, info.product_id, info.customer_id,
               info.core_count, info.peak_tops_int8, info.vip_sram_total_bytes,
               info.vip_sram_per_core[0], info.vip_sram_per_core[1],
               info.vip_sram_per_core[2], info.vip_sram_per_core[3],
               info.vip_sram_per_core[4], info.vip_sram_per_core[5],
               info.axi_sram_bytes, info.ocm_total_bytes,
               info.ocm_dpu_carveout_bytes, info.ocm_usable_bytes,
               info.dev_open_mask, info.powered_on ? "true" : "false",
               info.temp_mc, info.heap_idr,
               info.sysfs_cur_freq_hz, info.sysfs_min_freq_hz, info.sysfs_max_freq_hz,
               XRING_NPU_OPP0_HZ, XRING_NPU_OPP1_HZ, XRING_NPU_OPP2_HZ,
               XRING_NPU_OPP3_HZ, XRING_NPU_OPP4_HZ);
    } else {
        printf("chip=0x%04x rev=0x%04x pid=0x%08x cid=0x%08x cores=%u tops=%u "
               "vip_sram=%u ocm_usable=%u dev_mask=0x%x powered=%d temp_mc=%d "
               "sysfs_cur_hz=%u\n",
               info.chip_id, info.chip_version, info.product_id, info.customer_id,
               info.core_count, info.peak_tops_int8, info.vip_sram_total_bytes,
               info.ocm_usable_bytes, info.dev_open_mask, info.powered_on ? 1 : 0,
               info.temp_mc, info.sysfs_cur_freq_hz);
    }
    return 0;
}

static int cmd_run_mock(int argc, char **argv)
{
    const char *nbg_path = NULL;
    enum xring_npu_perf_level perf = XRING_NPU_PERF_MAX;
    uint32_t cores = 2u;
    uint32_t n_in = 2u;
    uint32_t n_out = 1u;
    bool overlap_test = false;
    bool cancel_test = false;
    bool json = false;
    uint8_t *nbg_buf = NULL;
    size_t nbg_len = 0u;
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops mops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_nnrt_device *dev = NULL;
    struct xring_npu_nnrt_prepared_model *model = NULL;
    struct xring_npu_nnrt_model_config mcfg;
    struct xring_npu_nbg_info minfo;
    struct xring_npu_buf_info in_bufs[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_buf_info out_bufs[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_nnrt_io_tensor in_t[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_nnrt_io_tensor out_t[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_job_info job;
    struct xring_npu_session *sess;
    bool overlap_rejected = false;
    bool cancel_ok = false;
    bool idle_released = false;
    uint32_t k;
    int i, rc;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) json = true;
        else if (strcmp(argv[i], "--overlap-test") == 0) overlap_test = true;
        else if (strcmp(argv[i], "--cancel-test") == 0) cancel_test = true;
        else if (strcmp(argv[i], "--nbg") == 0 && i + 1 < argc) nbg_path = argv[++i];
        else if (strcmp(argv[i], "--perf") == 0 && i + 1 < argc) {
            if (parse_perf_name(argv[++i], &perf) != 0) return 2;
        } else if (strcmp(argv[i], "--cores") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 10, &cores) != 0) return 2;
        } else if (strcmp(argv[i], "--inputs") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 10, &n_in) != 0) return 2;
        } else if (strcmp(argv[i], "--outputs") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 10, &n_out) != 0) return 2;
        } else {
            return 2;
        }
    }

    if (n_in == 0u || n_in > 8u || n_out == 0u || n_out > 8u ||
        cores == 0u || cores > XRING_NPU_CORE_COUNT)
        return 2;

    if (nbg_path) {
        rc = xring_npu_read_file_bounded(nbg_path, XRING_NPU_NBG_MAX_FILE_BYTES,
                                         &nbg_buf, &nbg_len);
        if (rc != 0) {
            if (json) print_err_json("run-mock", rc, xring_npu_strerror(rc));
            else fprintf(stderr, "run-mock: read nbg failed (%s)\n", xring_npu_strerror(rc));
            return 1;
        }
    } else {
        struct xring_npu_nbg_synth_tensor st_in[8];
        struct xring_npu_nbg_synth_tensor st_out[8];
        struct xring_npu_nbg_synth_spec spec;
        memset(st_in, 0, sizeof(st_in));
        memset(st_out, 0, sizeof(st_out));
        for (k = 0u; k < n_in; k++) {
            st_in[k].dim_count = 4u;
            st_in[k].dims[0] = 1u; st_in[k].dims[1] = 4u;
            st_in[k].dims[2] = 16u; st_in[k].dims[3] = 16u;
            st_in[k].format = XRING_NPU_FMT_UINT8;
            st_in[k].quant_format = XRING_NPU_QUANT_AFFINE_ASYM;
            st_in[k].scale_f32_bits = 0x3B808081u;
        }
        for (k = 0u; k < n_out; k++) {
            st_out[k].dim_count = 4u;
            st_out[k].dims[0] = 1u; st_out[k].dims[1] = 4u;
            st_out[k].dims[2] = 16u; st_out[k].dims[3] = 16u;
            st_out[k].format = XRING_NPU_FMT_UINT8;
            st_out[k].quant_format = XRING_NPU_QUANT_AFFINE_ASYM;
            st_out[k].scale_f32_bits = 0x3B808081u;
        }
        memset(&spec, 0, sizeof(spec));
        spec.network_name = "mock_e2e_net";
        spec.core_count = cores;
        spec.vip_sram_size = 131072u;
        spec.pool_size = 65536u;
        spec.input_count = n_in;
        spec.output_count = n_out;
        spec.inputs = st_in;
        spec.outputs = st_out;
        spec.embed_xcrc = true;
        rc = xring_npu_nbg_synth(&spec, &nbg_buf, &nbg_len);
        if (rc != 0)
            return 1;
    }

    rc = xring_npu_mock_dev_init(&mock);
    if (rc != 0) {
        xring_npu_free(nbg_buf);
        return 1;
    }
    mock.rpmsg_open_enodev_count = 2u; /* Exercise bounded rpmsg open backoff */
    xring_npu_mock_dev_ops(&mock, &mops);
    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &mops;
    scfg.idle_grace_ms = 1000u;

    rc = xring_npu_nnrt_device_open(&scfg, &dev);
    if (rc != 0) {
        xring_npu_mock_dev_destroy(&mock);
        xring_npu_free(nbg_buf);
        return 1;
    }

    memset(&mcfg, 0, sizeof(mcfg));
    mcfg.enable_float16 = true;
    mcfg.mode = perf_level_to_nnrt_mode(perf);
    mcfg.priority = XRING_NPU_NNRT_PRIO_HIGH;
    mcfg.require_nbg_integrity = (nbg_path == NULL);

    rc = xring_npu_nnrt_prepare_from_cache(dev, nbg_buf, nbg_len, &mcfg, &model);
    xring_npu_free(nbg_buf);
    if (rc != 0) {
        (void)xring_npu_nnrt_device_close(dev);
        xring_npu_mock_dev_destroy(&mock);
        if (json) print_err_json("run-mock", rc, xring_npu_strerror(rc));
        else fprintf(stderr, "run-mock: prepare failed (%s)\n", xring_npu_strerror(rc));
        return 1;
    }

    (void)xring_npu_nnrt_prepared_info(model, &minfo);
    sess = xring_npu_nnrt_device_session(dev);
    memset(in_bufs, 0, sizeof(in_bufs));
    memset(out_bufs, 0, sizeof(out_bufs));
    memset(in_t, 0, sizeof(in_t));
    memset(out_t, 0, sizeof(out_t));

    for (k = 0u; k < minfo.input_count; k++) {
        uint64_t sz64 = (minfo.inputs[k].byte_size + 4095u) & ~UINT64_C(4095);
        uint32_t sz;
        if (sz64 == 0u || sz64 > XRING_NPU_NBG_MAX_TENSOR_BYTES) {
            rc = -EFBIG;
            goto cleanup;
        }
        sz = (uint32_t)sz64;
        rc = xring_npu_buf_map_dmabuf(sess, (int32_t)(1000u + k), sz,
                                      XRING_NPU_MAP_FLAG_ALL,
                                      XRING_NPU_IOMMU_PROT_DEFAULT,
                                      true, &in_bufs[k]);
        if (rc != 0) goto cleanup;
        in_t[k].data_type = xring_npu_format_to_nnrt_dtype(minfo.inputs[k].format);
        in_t[k].layout = XRING_NPU_NNRT_LAYOUT_NCHW;
        in_t[k].dim_count = minfo.inputs[k].dim_count;
        memcpy(in_t[k].dims, minfo.inputs[k].dims, sizeof(in_t[k].dims));
        in_t[k].buf_handle = in_bufs[k].handle;
        in_t[k].offset = 0u;
        in_t[k].data_length = (uint32_t)minfo.inputs[k].byte_size;
    }
    for (k = 0u; k < minfo.output_count; k++) {
        uint64_t sz64 = (minfo.outputs[k].byte_size + 4095u) & ~UINT64_C(4095);
        uint32_t sz;
        if (sz64 == 0u || sz64 > XRING_NPU_NBG_MAX_TENSOR_BYTES) {
            rc = -EFBIG;
            goto cleanup;
        }
        sz = (uint32_t)sz64;
        rc = xring_npu_buf_map_dmabuf(sess, (int32_t)(2000u + k), sz,
                                      XRING_NPU_MAP_FLAG_ALL,
                                      XRING_NPU_IOMMU_PROT_DEFAULT,
                                      true, &out_bufs[k]);
        if (rc != 0) goto cleanup;
        out_t[k].data_type = xring_npu_format_to_nnrt_dtype(minfo.outputs[k].format);
        out_t[k].layout = XRING_NPU_NNRT_LAYOUT_NCHW;
        out_t[k].dim_count = minfo.outputs[k].dim_count;
        memcpy(out_t[k].dims, minfo.outputs[k].dims, sizeof(out_t[k].dims));
        out_t[k].buf_handle = out_bufs[k].handle;
        out_t[k].offset = 0u;
        out_t[k].data_length = (uint32_t)minfo.outputs[k].byte_size;
    }

    if (overlap_test) {
        struct xring_npu_nnrt_io_tensor tmp_ins[XRING_NPU_NBG_MAX_TENSORS];
        struct xring_npu_nnrt_io_tensor tmp_outs[XRING_NPU_NBG_MAX_TENSORS];
        memcpy(tmp_ins, in_t, sizeof(tmp_ins));
        memcpy(tmp_outs, out_t, sizeof(tmp_outs));
        if (out_t[0].data_length <= in_bufs[0].size) {
            tmp_outs[0].buf_handle = in_t[0].buf_handle;
            tmp_outs[0].offset = 0u;
        } else {
            tmp_ins[0].buf_handle = out_t[0].buf_handle;
            tmp_ins[0].offset = 0u;
        }
        overlap_rejected = (xring_npu_nnrt_run(model, tmp_ins, minfo.input_count,
                                               tmp_outs, minfo.output_count, &job) == -EADDRINUSE);
    }

    if (cancel_test) {
        struct xring_npu_tensor_binding ib[XRING_NPU_NBG_MAX_TENSORS];
        struct xring_npu_tensor_binding ob[XRING_NPU_NBG_MAX_TENSORS];
        struct xring_npu_submit_req sreq;
        uint32_t jid = 0u;
        memset(ib, 0, sizeof(ib));
        memset(ob, 0, sizeof(ob));
        for (k = 0u; k < minfo.input_count; k++) {
            ib[k].buf_handle = in_t[k].buf_handle;
            ib[k].length = in_t[k].data_length;
        }
        for (k = 0u; k < minfo.output_count; k++) {
            ob[k].buf_handle = out_t[k].buf_handle;
            ob[k].length = out_t[k].data_length;
        }
        memset(&sreq, 0, sizeof(sreq));
        sreq.model_handle = xring_npu_nnrt_prepared_handle(model);
        sreq.perf_level = perf;
        sreq.num_inputs = minfo.input_count;
        sreq.num_outputs = minfo.output_count;
        sreq.inputs = ib;
        sreq.outputs = ob;
        if (xring_npu_job_submit(sess, &sreq, &jid) == 0 &&
            xring_npu_job_cancel(sess, jid) == 0 &&
            xring_npu_job_reap(sess, jid) == 0)
            cancel_ok = true;
    }

    memset(&job, 0, sizeof(job));
    rc = xring_npu_nnrt_run(model, in_t, minfo.input_count,
                            out_t, minfo.output_count, &job);

cleanup:
    for (k = 0u; k < minfo.input_count; k++) {
        if (in_bufs[k].handle != 0u)
            (void)xring_npu_buf_unmap(sess, in_bufs[k].handle);
    }
    for (k = 0u; k < minfo.output_count; k++) {
        if (out_bufs[k].handle != 0u)
            (void)xring_npu_buf_unmap(sess, out_bufs[k].handle);
    }
    (void)xring_npu_nnrt_prepared_destroy(model);
    xring_npu_mock_dev_advance_ms(&mock, 1000u);
    (void)xring_npu_session_release_idle(sess, false, &idle_released);
    {
        uint64_t fds_left = mock.open_fd_count;
        uint32_t final_hz = mock.voted_min_hz;
        uint64_t boots = mock.boot_count;
        uint64_t shutdowns = mock.shutdown_count;
        bool pwr = mock.powered_on;
        (void)xring_npu_nnrt_device_close(dev);
        xring_npu_mock_dev_destroy(&mock);

        if (rc != 0 || (overlap_test && !overlap_rejected) ||
            (cancel_test && !cancel_ok) || !idle_released ||
            fds_left != 0u || final_hz != 0u || pwr) {
            if (json) print_err_json("run-mock", (rc != 0) ? rc : -EIO, "mock run gate failed");
            else fprintf(stderr, "run-mock: failed rc=%d\n", rc);
            return 1;
        }

        if (json) {
            printf("{\"command\":\"run-mock\",\"passed\":true,\"network_name\":");
            print_json_str(minfo.network_name);
            printf(",\"inputs\":%u,\"outputs\":%u,\"total_in_bytes\":%llu,"
                   "\"total_out_bytes\":%llu,\"voted_freq_hz\":%u,"
                   "\"final_freq_hz\":%u,\"idle_released\":%s,\"open_fds_after\":%llu,"
                   "\"boot_count\":%llu,\"shutdown_count\":%llu,"
                   "\"overlap_rejected\":%s,\"cancel_ok\":%s}\n",
                   job.num_inputs, job.num_outputs,
                   (unsigned long long)job.total_in_bytes,
                   (unsigned long long)job.total_out_bytes,
                   job.voted_freq_hz, final_hz,
                   idle_released ? "true" : "false",
                   (unsigned long long)fds_left,
                   (unsigned long long)boots, (unsigned long long)shutdowns,
                   overlap_rejected ? "true" : "false",
                   cancel_ok ? "true" : "false");
        } else {
            printf("run-mock: PASS net=%s in=%u out=%u voted_hz=%u idle_released=1 fds=0\n",
                   minfo.network_name, job.num_inputs, job.num_outputs, job.voted_freq_hz);
        }
    }
    return 0;
}

static int parse_hw_perf_arg(const char *s, enum xring_npu_perf_level *out)
{
    uint32_t v = 0u;

    if (!s || !out)
        return -EINVAL;
    if (parse_u32_strict(s, 10, &v) == 0) {
        if (v < 1u || v > 4u)
            return -EINVAL;
        *out = (enum xring_npu_perf_level)v;
        return 0;
    }
    if (parse_perf_name(s, out) == 0 && *out != XRING_NPU_PERF_IDLE)
        return 0;
    return -EINVAL;
}

static int cmd_run_hw(int argc, char **argv)
{
    const char *model_path = NULL;
    const char *bundle_path = NULL;
    const char *dev_root = "/dev";
    const char *in_paths[XRING_NPU_NBG_MAX_TENSORS];
    const char *out_paths[XRING_NPU_NBG_MAX_TENSORS];
    uint32_t n_in = 0u;
    uint32_t n_out = 0u;
    enum xring_npu_perf_level perf = XRING_NPU_PERF_MAX;
    bool use_mock = false;
    bool json = false;
    uint8_t *nbg_buf = NULL;
    size_t nbg_len = 0u;
    uint8_t *bundle_buf = NULL;
    size_t bundle_len = 0u;
    struct xring_npu_nbg_parse_opts popts;
    struct xring_npu_nbg_info nbg_info;
    uint8_t *in_bufs[XRING_NPU_NBG_MAX_TENSORS];
    size_t in_lens[XRING_NPU_NBG_MAX_TENSORS];
    uint8_t *out_bufs[XRING_NPU_NBG_MAX_TENSORS];
    size_t out_lens[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_hw_io_slice in_slices[XRING_NPU_NBG_MAX_TENSORS];
    struct xring_npu_hw_out_slice out_slices[XRING_NPU_NBG_MAX_TENSORS];
    char out_sha_hex[XRING_NPU_NBG_MAX_TENSORS][65];
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops mops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_hw_exec_req hreq;
    struct xring_npu_hw_nbg_exec_req nreq;
    struct xring_npu_vip_link_opts lopts;
    struct xring_npu_vip_mem_sizes lsz;
    struct xring_npu_hw_exec_result hres;
    bool use_auto_link = false;
    bool mock_inited = false;
    uint64_t fds_after = 0u;
    const char *err_detail = NULL;
    uint32_t k;
    int i, rc = 0;

    memset(in_paths, 0, sizeof(in_paths));
    memset(out_paths, 0, sizeof(out_paths));
    memset(in_bufs, 0, sizeof(in_bufs));
    memset(in_lens, 0, sizeof(in_lens));
    memset(out_bufs, 0, sizeof(out_bufs));
    memset(out_lens, 0, sizeof(out_lens));
    memset(in_slices, 0, sizeof(in_slices));
    memset(out_slices, 0, sizeof(out_slices));
    memset(out_sha_hex, 0, sizeof(out_sha_hex));
    memset(&lopts, 0, sizeof(lopts));
    memset(&lsz, 0, sizeof(lsz));
    memset(&hres, 0, sizeof(hres));

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json = true;
        } else if (strcmp(argv[i], "--mock") == 0) {
            use_mock = true;
        } else if (strcmp(argv[i], "--model") == 0 && i + 1 < argc) {
            model_path = argv[++i];
            if (model_path[0] == '\0') return 2;
        } else if (strcmp(argv[i], "--cmd-bundle") == 0 && i + 1 < argc) {
            bundle_path = argv[++i];
            if (bundle_path[0] == '\0') return 2;
        } else if (strcmp(argv[i], "--dev-root") == 0 && i + 1 < argc) {
            dev_root = argv[++i];
            if (dev_root[0] == '\0') return 2;
        } else if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) {
            if (n_in >= XRING_NPU_NBG_MAX_TENSORS || argv[i + 1][0] == '\0') return 2;
            in_paths[n_in++] = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            if (n_out >= XRING_NPU_NBG_MAX_TENSORS || argv[i + 1][0] == '\0') return 2;
            out_paths[n_out++] = argv[++i];
        } else if (strcmp(argv[i], "--perf") == 0 && i + 1 < argc) {
            if (parse_hw_perf_arg(argv[++i], &perf) != 0) return 2;
        } else {
            return 2;
        }
    }

    if (!model_path || n_in == 0u || n_out == 0u)
        return 2;
    for (k = 0u; k < n_out; k++) {
        uint32_t j;
        for (j = k + 1u; j < n_out; j++) {
            if (strcmp(out_paths[k], out_paths[j]) == 0)
                return 2;
        }
    }

    /* 1. Read & validate .nb strictly with XRING_NPU_NBG_F_FORBID_XCRC. */
    rc = xring_npu_read_file_bounded(model_path, XRING_NPU_NBG_MAX_FILE_BYTES,
                                     &nbg_buf, &nbg_len);
    if (rc != 0) {
        err_detail = "failed to read model .nb";
        goto fail;
    }
    memset(&popts, 0, sizeof(popts));
    popts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
    rc = xring_npu_nbg_parse(nbg_buf, nbg_len, &popts, &nbg_info);
    if (rc != 0) {
        err_detail = "model .nb failed strict validation (XRING_NPU_NBG_F_FORBID_XCRC)";
        goto fail;
    }

    /* 2. Validate exact input/output tensor counts and byte sizes against NBG metadata. */
    if (n_in != nbg_info.input_count || n_out != nbg_info.output_count) {
        rc = -EINVAL;
        err_detail = "input/output tensor count does not match NBG model";
        goto fail;
    }
    for (k = 0u; k < n_in; k++) {
        rc = xring_npu_read_file_bounded(in_paths[k], XRING_NPU_NBG_MAX_TENSOR_BYTES,
                                         &in_bufs[k], &in_lens[k]);
        if (rc != 0) {
            err_detail = "failed to read input tensor file";
            goto fail;
        }
        if ((uint64_t)in_lens[k] != nbg_info.inputs[k].byte_size) {
            rc = -EINVAL;
            err_detail = "input tensor byte size mismatch against NBG header";
            goto fail;
        }
        in_slices[k].in_data = in_bufs[k];
        in_slices[k].in_len = in_lens[k];
    }

    for (k = 0u; k < n_out; k++) {
        if (nbg_info.outputs[k].byte_size == 0u ||
            nbg_info.outputs[k].byte_size > XRING_NPU_NBG_MAX_TENSOR_BYTES) {
            rc = -EFBIG;
            err_detail = "output tensor size exceeds runtime limit";
            goto fail;
        }
    }

    /*
     * 3. Dispatch link mode:
     *  - No --cmd-bundle: auto-link bare executable VPMN .nb via independent VIP9000 linker
     *    (non-executable metadata/synth .nb fails closed with -ENOTSUP).
     *  - --cmd-bundle XNCB v2: validate CRC-32 & source .nb SHA-256, then live-link .nb
     *    against real kernel-assigned DMA-BUF (vip_da, mcu_va) with bundle flags/timeout.
     *  - --cmd-bundle XNCB v1: execute legacy Stage 1 bundle path (100% compatible).
     */
    if (!bundle_path) {
        rc = xring_npu_vip_calc_sizes(nbg_buf, nbg_len, NULL, 0u, NULL, &lsz);
        if (rc != 0) {
            err_detail = "bare .nb is not executable (independent linker requires executable STATES_TABLE/ops; or supply --cmd-bundle)";
            goto fail;
        }
        use_auto_link = true;
    } else {
        rc = xring_npu_read_file_bounded(bundle_path, XRING_NPU_CMD_BUNDLE_MAX_BYTES,
                                         &bundle_buf, &bundle_len);
        if (rc != 0) {
            err_detail = "failed to read --cmd-bundle";
            goto fail;
        }
        if (bundle_len >= 8u) {
            uint32_t bmagic = ((uint32_t)bundle_buf[0]) | ((uint32_t)bundle_buf[1] << 8) |
                              ((uint32_t)bundle_buf[2] << 16) | ((uint32_t)bundle_buf[3] << 24);
            uint32_t bver = ((uint32_t)bundle_buf[4]) | ((uint32_t)bundle_buf[5] << 8) |
                            ((uint32_t)bundle_buf[6] << 16) | ((uint32_t)bundle_buf[7] << 24);
            if (bmagic == XRING_NPU_CMD_BUNDLE_MAGIC_LE &&
                bver == XRING_NPU_CMD_BUNDLE_VERSION_V2) {
                struct xring_npu_vip_link_result v2;
                rc = xring_npu_vip_parse_xncb_v2(bundle_buf, bundle_len, &v2);
                if (rc != 0) {
                    err_detail = "invalid or corrupted XNCB v2 --cmd-bundle";
                    goto fail;
                }
                if (memcmp(v2.nbg_info.file_sha256, nbg_info.file_sha256, 32u) != 0) {
                    xring_npu_vip_link_result_free(&v2);
                    rc = -EBADMSG;
                    err_detail = "XNCB v2 --cmd-bundle nbg_sha256 does not match --model .nb";
                    goto fail;
                }
                lopts.flags = v2.flags;
                lopts.timeout_ms = v2.vtd.timeout;
                lopts.core_id_base = v2.layout.core_ids[0];
                xring_npu_vip_link_result_free(&v2);
                use_auto_link = true;
            }
        }
    }

    for (k = 0u; k < n_out; k++) {
        out_lens[k] = (size_t)nbg_info.outputs[k].byte_size;
        out_bufs[k] = (uint8_t *)calloc(1u, out_lens[k]);
        if (!out_bufs[k]) {
            rc = -ENOMEM;
            err_detail = "out of memory allocating output tensor buffer";
            goto fail;
        }
        out_slices[k].out_data = out_bufs[k];
        out_slices[k].out_len = out_lens[k];
    }

    /* 4. Open session (mock or real /dev/hpc-*), run 4-phase RPMSG exec_hw_bundle. */
    memset(&scfg, 0, sizeof(scfg));
    scfg.dev_root = dev_root;
    if (use_mock) {
        rc = xring_npu_mock_dev_init(&mock);
        if (rc != 0) {
            err_detail = "mock backend init failed";
            goto fail;
        }
        mock_inited = true;
        xring_npu_mock_dev_ops(&mock, &mops);
        scfg.ops = &mops;
    }

    rc = xring_npu_session_create(&scfg, &sess);
    if (rc != 0) {
        err_detail = "session create failed";
        goto fail;
    }

    if (use_auto_link) {
        memset(&nreq, 0, sizeof(nreq));
        nreq.nbg_buf = nbg_buf;
        nreq.nbg_len = nbg_len;
        nreq.link_opts = &lopts;
        nreq.perf_level = perf;
        nreq.priority = 1u;
        nreq.num_inputs = n_in;
        nreq.num_outputs = n_out;
        nreq.inputs = in_slices;
        nreq.outputs = out_slices;
        rc = xring_npu_session_exec_hw_nbg(sess, &nreq, &hres);
    } else {
        memset(&hreq, 0, sizeof(hreq));
        hreq.nbg_info = &nbg_info;
        hreq.cmd_bundle = bundle_buf;
        hreq.cmd_bundle_len = bundle_len;
        hreq.perf_level = perf;
        hreq.priority = 1u;
        hreq.num_inputs = n_in;
        hreq.num_outputs = n_out;
        hreq.inputs = in_slices;
        hreq.outputs = out_slices;
        rc = xring_npu_session_exec_hw_bundle(sess, &hreq, &hres);
    }
    (void)xring_npu_session_destroy(sess);
    sess = NULL;
    if (mock_inited) {
        fds_after = mock.open_fd_count;
        xring_npu_mock_dev_destroy(&mock);
        mock_inited = false;
    }
    if (rc != 0) {
        err_detail = "hardware RPMSG execution failed";
        goto fail;
    }
    if (use_mock && fds_after != 0u) {
        rc = -EIO;
        err_detail = "mock backend reported non-zero open_fd_count after teardown";
        goto fail;
    }

    /* 5. Atomically write output tensors and compute FIPS 180-4 SHA-256 digests. */
    for (k = 0u; k < n_out; k++) {
        uint8_t digest[32];
        rc = xring_npu_write_file_atomic(out_paths[k], out_bufs[k], out_lens[k]);
        if (rc != 0) {
            err_detail = "failed to write output tensor atomically";
            goto fail;
        }
        xring_npu_sha256(out_bufs[k], out_lens[k], digest);
        (void)xring_npu_hex_encode(digest, 32u, out_sha_hex[k], sizeof(out_sha_hex[k]));
    }

    if (json) {
        printf("{\"command\":\"run-hw\",\"passed\":true,\"mock\":%s,\"linked_auto\":%s,\"model\":",
               use_mock ? "true" : "false", use_auto_link ? "true" : "false");
        print_json_str(model_path);
        fputs(",\"network_name\":", stdout);
        print_json_str(nbg_info.network_name);
        printf(",\"stream_id\":%u,\"task_id\":%u,\"fw_status\":%d,"
               "\"hw_time_us\":%llu,\"ts_recv\":%llu,\"ts_fw\":%llu,\"ts_hw\":%llu,"
               "\"voted_freq_hz\":%u,\"inputs\":%u,\"outputs\":%u,"
               "\"out_sha256\":\"%s\",\"outputs_sha256\":[",
               hres.stream_id, hres.task_id, hres.fw_status,
               (unsigned long long)hres.hw_time_us,
               (unsigned long long)hres.ts_recv,
               (unsigned long long)hres.ts_fw,
               (unsigned long long)hres.ts_hw,
               hres.voted_freq_hz, n_in, n_out, out_sha_hex[0]);
        for (k = 0u; k < n_out; k++)
            printf("%s\"%s\"", (k > 0u) ? "," : "", out_sha_hex[k]);
        printf("],\"open_fds_after\":%llu}\n", (unsigned long long)fds_after);
    } else {
        printf("run-hw: PASS net=%s stream_id=%u task_id=%u fw_status=%d "
               "hw_time_us=%llu out_sha256=%s\n",
               nbg_info.network_name, hres.stream_id, hres.task_id, hres.fw_status,
               (unsigned long long)hres.hw_time_us, out_sha_hex[0]);
    }

    rc = 0;

fail:
    if (sess)
        (void)xring_npu_session_destroy(sess);
    if (mock_inited)
        xring_npu_mock_dev_destroy(&mock);
    xring_npu_free(nbg_buf);
    xring_npu_free(bundle_buf);
    for (k = 0u; k < XRING_NPU_NBG_MAX_TENSORS; k++) {
        xring_npu_free(in_bufs[k]);
        free(out_bufs[k]);
    }
    if (rc != 0) {
        if (json) {
            printf("{\"command\":\"run-hw\",\"valid\":false,\"passed\":false,"
                   "\"error\":%d,\"fw_status\":%d,\"message\":",
                   rc, hres.fw_status);
            print_json_str(err_detail ? err_detail : xring_npu_strerror(rc));
            puts("}");
        } else {
            fprintf(stderr, "run-hw: failed (%d: %s; fw_status=%d)\n",
                    rc, err_detail ? err_detail : xring_npu_strerror(rc), hres.fw_status);
        }
        return 1;
    }
    return 0;
}

static int cmd_link_nbg(int argc, char **argv)
{
    const char *model_path = NULL;
    const char *out_bundle_path = NULL;
    const char *dump_dir = NULL;
    bool json = false;
    bool coeff_base_rel = false;
    struct xring_npu_vip_buf_addrs addrs;
    struct xring_npu_vip_link_opts lopts;
    struct xring_npu_nbg_parse_opts popts;
    struct xring_npu_nbg_info nbg_info;
    struct xring_npu_vip_link_result res;
    uint8_t *nbg_buf = NULL;
    size_t nbg_len = 0u;
    uint8_t *xncb_buf = NULL;
    size_t xncb_len = 0u;
    uint8_t xncb_sha[32];
    char xncb_sha_hex[65];
    char nbg_sha_hex[65];
    char init_hex[XRING_NPU_VIP_PREAMBLE_BYTES * 2u + 1u];
    const char *err_detail = NULL;
    bool linked = false;
    uint32_t r, g, k;
    int i, rc = 0;

    memset(&addrs, 0, sizeof(addrs));
    addrs.vip_da[XRING_NPU_VIP_ROLE_CMD_MEM]     = 0x01000000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_CMD_MEM]     = 0xA1000000u;
    addrs.vip_da[XRING_NPU_VIP_ROLE_INIT_STATES] = 0x02000000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_INIT_STATES] = 0xA2000000u;
    addrs.vip_da[XRING_NPU_VIP_ROLE_COEFF_HDR]   = 0x03000000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_COEFF_HDR]   = 0xA3000000u;
    addrs.vip_da[XRING_NPU_VIP_ROLE_COEFF_MEM]   = 0x04000000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_COEFF_MEM]   = 0xA4000000u;
    addrs.vip_da[XRING_NPU_VIP_ROLE_MEM_POOL]    = 0x05000000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_MEM_POOL]    = 0xA5000000u;
    addrs.vip_da[XRING_NPU_VIP_ROLE_PPU]         = 0x06000000u;
    addrs.mcu_va[XRING_NPU_VIP_ROLE_PPU]         = 0xA6000000u;
    memset(&lopts, 0, sizeof(lopts));
    memset(&res, 0, sizeof(res));

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json = true;
        } else if (strcmp(argv[i], "--coeff-base-rel") == 0) {
            coeff_base_rel = true;
        } else if (strcmp(argv[i], "--model") == 0 && i + 1 < argc) {
            model_path = argv[++i];
            if (model_path[0] == '\0') return 2;
        } else if (strcmp(argv[i], "--out-bundle") == 0 && i + 1 < argc) {
            out_bundle_path = argv[++i];
            if (out_bundle_path[0] == '\0') return 2;
        } else if (strcmp(argv[i], "--dump-dir") == 0 && i + 1 < argc) {
            dump_dir = argv[++i];
            if (dump_dir[0] == '\0') return 2;
        } else if (strcmp(argv[i], "--cmd-vip-da") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 0, &addrs.vip_da[XRING_NPU_VIP_ROLE_CMD_MEM]) != 0) return 2;
        } else if (strcmp(argv[i], "--cmd-mcu-va") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 0, &addrs.mcu_va[XRING_NPU_VIP_ROLE_CMD_MEM]) != 0) return 2;
        } else if (strcmp(argv[i], "--init-vip-da") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 0, &addrs.vip_da[XRING_NPU_VIP_ROLE_INIT_STATES]) != 0) return 2;
        } else if (strcmp(argv[i], "--init-mcu-va") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 0, &addrs.mcu_va[XRING_NPU_VIP_ROLE_INIT_STATES]) != 0) return 2;
        } else if (strcmp(argv[i], "--chdr-vip-da") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 0, &addrs.vip_da[XRING_NPU_VIP_ROLE_COEFF_HDR]) != 0) return 2;
        } else if (strcmp(argv[i], "--coeff-vip-da") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 0, &addrs.vip_da[XRING_NPU_VIP_ROLE_COEFF_MEM]) != 0) return 2;
        } else if (strcmp(argv[i], "--pool-vip-da") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 0, &addrs.vip_da[XRING_NPU_VIP_ROLE_MEM_POOL]) != 0) return 2;
        } else if (strcmp(argv[i], "--ppu-vip-da") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 0, &addrs.vip_da[XRING_NPU_VIP_ROLE_PPU]) != 0) return 2;
        } else {
            return 2;
        }
    }

    if (!model_path || !out_bundle_path)
        return 2;

    rc = xring_npu_read_file_bounded(model_path, XRING_NPU_NBG_MAX_FILE_BYTES,
                                     &nbg_buf, &nbg_len);
    if (rc != 0) {
        err_detail = "failed to read model .nb";
        goto fail;
    }

    memset(&popts, 0, sizeof(popts));
    popts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
    rc = xring_npu_nbg_parse(nbg_buf, nbg_len, &popts, &nbg_info);
    if (rc != 0) {
        err_detail = "model .nb failed strict validation (XRING_NPU_NBG_F_FORBID_XCRC)";
        goto fail;
    }

    if (coeff_base_rel)
        lopts.flags |= XRING_NPU_VIP_LINK_F_COEFF_BASE_REL;
    rc = xring_npu_vip_link_nbg(nbg_buf, nbg_len, &addrs, &lopts, &res);
    if (rc != 0) {
        err_detail = "independent VIP9000 linker failed";
        goto fail;
    }
    linked = true;

    rc = xring_npu_vip_export_xncb(&res, &xncb_buf, &xncb_len);
    if (rc != 0) {
        err_detail = "failed to export XNCB v2 bundle";
        goto fail;
    }
    rc = xring_npu_write_file_atomic(out_bundle_path, xncb_buf, xncb_len);
    if (rc != 0) {
        err_detail = "failed to write --out-bundle atomically";
        goto fail;
    }

    if (dump_dir) {
        for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
            char pbuf[PATH_MAX];
            int nw;
            if (!res.bufs[r] || res.buf_sizes[r] == 0u)
                continue;
            nw = snprintf(pbuf, sizeof(pbuf), "%s/%s.bin", dump_dir, xring_npu_vip_role_name(r));
            if (nw <= 0 || (size_t)nw >= sizeof(pbuf)) {
                rc = -ENAMETOOLONG;
                err_detail = "dump path too long";
                goto fail;
            }
            rc = xring_npu_write_file_atomic(pbuf, res.bufs[r], res.buf_sizes[r]);
            if (rc != 0) {
                err_detail = "failed to dump linked segment";
                goto fail;
            }
        }
    }

    xring_npu_sha256(xncb_buf, xncb_len, xncb_sha);
    (void)xring_npu_hex_encode(xncb_sha, 32u, xncb_sha_hex, sizeof(xncb_sha_hex));
    (void)xring_npu_hex_encode(res.nbg_info.file_sha256, 32u, nbg_sha_hex, sizeof(nbg_sha_hex));
    (void)xring_npu_hex_encode(res.bufs[XRING_NPU_VIP_ROLE_INIT_STATES],
                               XRING_NPU_VIP_PREAMBLE_BYTES, init_hex, sizeof(init_hex));

    if (json) {
        bool first_seg = true;
        printf("{\"command\":\"link-nbg\",\"passed\":true,\"model\":");
        print_json_str(model_path);
        fputs(",\"out_bundle\":", stdout);
        print_json_str(out_bundle_path);
        fputs(",\"network_name\":", stdout);
        print_json_str(res.nbg_info.network_name);
        printf(",\"version\":\"0x%08x\",\"hw_target\":\"0x%08x\",\"feature_db_flags\":\"0x%08x\","
               "\"core_count\":%u,\"vip_sram_size\":%u,\"pool_size\":%u,"
               "\"exec_ops\":%u,\"sh_ops\":%u,\"nn_ops\":%u,\"nbg_patches\":%u,\"split_count\":%u,"
               "\"main_cmd_off\":%u,\"main_cmd_size\":%u,\"main_cmd_used\":%u,"
               "\"nbg_sha256\":\"%s\",\"bundle_version\":2,\"bundle_bytes\":%zu,"
               "\"bundle_sha256\":\"%s\",\"init_states_hex\":\"%s\",\"segments\":[",
               res.nbg_info.version, res.nbg_info.hw_target, res.nbg_info.feature_db_flags,
               res.layout.sizes.core_count, res.nbg_info.vip_sram_size, res.layout.sizes.pool_size,
               res.layout.sizes.exec_op_count, res.layout.sizes.sh_op_count,
               res.layout.sizes.nn_op_count, res.layout.sizes.patch_count,
               res.layout.sizes.split_count,
               res.layout.sizes.main_cmd_off, res.layout.sizes.main_cmd_size,
               res.layout.sizes.main_cmd_used, nbg_sha_hex, xncb_len, xncb_sha_hex, init_hex);
        for (r = 0u; r < XRING_NPU_VIP_ROLE_COUNT; r++) {
            uint8_t sdig[32];
            char shex[65];
            if (res.buf_sizes[r] == 0u)
                continue;
            if (res.bufs[r]) {
                xring_npu_sha256(res.bufs[r], res.buf_sizes[r], sdig);
                (void)xring_npu_hex_encode(sdig, 32u, shex, sizeof(shex));
            } else {
                strcpy(shex, "zero-device-only");
            }
            printf("%s{\"role\":%u,\"name\":\"%s\",\"vip_da\":\"0x%08x\",\"mcu_va\":\"0x%08x\","
                   "\"size\":%u,\"sha256\":\"%s\"}",
                   first_seg ? "" : ",", r, xring_npu_vip_role_name(r),
                   res.layout.addrs.vip_da[r], res.layout.addrs.mcu_va[r],
                   res.buf_sizes[r], shex);
            first_seg = false;
        }
        printf("],\"vtd\":{\"version\":\"0x%08x\",\"core_count\":%u,\"vip_sram_size\":%u,"
               "\"timeout_ms\":%u,\"subtask_count\":%u},"
               "\"subtask\":{\"flags\":%u,\"cmd_desc\":[",
               res.vtd.version, res.vtd.core_count, res.vtd.vip_sram_size,
               res.vtd.timeout, res.vtd.subtask_count, res.subtask.flags);
        for (k = 0u; k < 3u; k++) {
            printf("%s{\"vip_da\":\"0x%08x\",\"mcu_va\":\"0x%08x\",\"size\":%u,\"patch_cnt\":%u}",
                   (k > 0u) ? "," : "",
                   res.subtask.cmd_desc[k].id_or_addr,
                   res.subtask.cmd_desc[k].physical_vip_da,
                   res.subtask.cmd_desc[k].size,
                   res.subtask.cmd_desc[k].patch_cnt);
        }
        printf("]},\"patch16_count\":%u,\"io_patch_count\":%u,\"io_patches\":[",
               res.patch16_count, res.io_group_count);
        for (g = 0u; g < res.io_group_count; g++) {
            const struct xring_npu_vip_io_group *grp = &res.io_groups[g];
            printf("%s{\"type\":%u,\"kind\":\"%s\",\"index\":%u,\"size_align64\":%u,"
                   "\"count\":%u,\"hits\":[",
                   (g > 0u) ? "," : "", grp->type,
                   (grp->type == XRING_NPU_IOPATCH_TYPE_INPUT) ? "input" : "output",
                   grp->tensor_index, grp->size_align64, grp->hit_count);
            for (k = 0u; k < grp->hit_count; k++) {
                printf("%s{\"mcu_va\":\"0x%08x\",\"src_off\":%u,\"transformed\":%u,\"seg_off\":%u}",
                       (k > 0u) ? "," : "", grp->hits[k].mcu_va, grp->hits[k].src_offset,
                       grp->hits[k].transformed, grp->hits[k].seg_byte_off);
            }
            fputs("]}", stdout);
        }
        puts("]}");
    } else {
        printf("link-nbg: PASS net=%s cores=%u cmd=0x%x init=0x%x chdr=0x%x coeff=0x%x pool=0x%x "
               "main=[0x%x sz=0x%x] patch16=%u io_patches=%u bundle_bytes=%zu sha256=%s\n",
               res.nbg_info.network_name, res.layout.sizes.core_count,
               res.buf_sizes[XRING_NPU_VIP_ROLE_CMD_MEM],
               res.buf_sizes[XRING_NPU_VIP_ROLE_INIT_STATES],
               res.buf_sizes[XRING_NPU_VIP_ROLE_COEFF_HDR],
               res.buf_sizes[XRING_NPU_VIP_ROLE_COEFF_MEM],
               res.buf_sizes[XRING_NPU_VIP_ROLE_MEM_POOL],
               res.layout.sizes.main_cmd_off, res.layout.sizes.main_cmd_size,
               res.patch16_count, res.io_group_count, xncb_len, xncb_sha_hex);
    }
    rc = 0;

fail:
    if (linked)
        xring_npu_vip_link_result_free(&res);
    xring_npu_free(nbg_buf);
    xring_npu_free(xncb_buf);
    if (rc != 0) {
        if (json) {
            printf("{\"command\":\"link-nbg\",\"passed\":false,\"error\":%d,\"message\":", rc);
            print_json_str(err_detail ? err_detail : xring_npu_strerror(rc));
            puts("}");
        } else {
            fprintf(stderr, "link-nbg: failed (%d: %s)\n",
                    rc, err_detail ? err_detail : xring_npu_strerror(rc));
        }
        return 1;
    }
    return 0;
}

static int cmd_nnrt_caps(int argc, char **argv)
{
    struct xring_npu_nnrt_caps caps;
    bool json = false;
    bool has_op = false;
    uint32_t op_id = 0u;
    bool op_sup = false;
    const char *custom_name = NULL;
    int i;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) json = true;
        else if (strcmp(argv[i], "--op-id") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 10, &op_id) != 0) return 2;
            has_op = true;
        } else {
            return 2;
        }
    }

    if (xring_npu_nnrt_query_caps(NULL, &caps) != 0)
        return 1;
    if (has_op) {
        (void)xring_npu_nnrt_get_supported_ops(&op_id, 1u, &op_sup);
        custom_name = xring_npu_nnrt_custom_op_name(op_id);
    }

    if (json) {
        printf("{\"command\":\"nnrt-caps\",\"hdi_version\":\"%u.%u\",\"device_name\":",
               caps.hdi_major, caps.hdi_minor);
        print_json_str(caps.device_name);
        fputs(",\"vendor_name\":", stdout);
        print_json_str(caps.vendor_name);
        printf(",\"device_type\":%u,\"float16\":%s,\"int4_uint4\":%s,\"bfloat16\":%s,"
               "\"perf_mode\":%s,\"priority\":%s,\"dynamic_input\":%s,"
               "\"model_cache\":%s,\"offline_aot_only\":%s,"
               "\"primary_ops\":%u,\"custom_ops\":%u,\"total_ops\":%u,"
               "\"vip_sram_bytes\":%u,\"ocm_usable_bytes\":%u,"
               "\"core_count\":%u,\"max_freq_hz\":%u",
               (unsigned int)caps.device_type,
               caps.float16_supported ? "true" : "false",
               caps.int4_uint4_supported ? "true" : "false",
               caps.bfloat16_supported ? "true" : "false",
               caps.perf_mode_supported ? "true" : "false",
               caps.priority_supported ? "true" : "false",
               caps.dynamic_input_supported ? "true" : "false",
               caps.model_cache_supported ? "true" : "false",
               caps.offline_aot_only ? "true" : "false",
               caps.primary_op_count, caps.custom_op_count, caps.total_op_count,
               caps.vip_sram_bytes, caps.ocm_usable_bytes,
               caps.core_count, caps.max_freq_hz);
        if (has_op) {
            printf(",\"queried_op_id\":%u,\"queried_op_supported\":%s,\"custom_op_name\":",
                   op_id, op_sup ? "true" : "false");
            if (custom_name) print_json_str(custom_name);
            else fputs("null", stdout);
        }
        puts("}");
    } else {
        printf("nnrt_hdi=%u.%u dev=%s ops=%u+%u=%u vip_sram=%u max_hz=%u\n",
               caps.hdi_major, caps.hdi_minor, caps.device_name,
               caps.primary_op_count, caps.custom_op_count, caps.total_op_count,
               caps.vip_sram_bytes, caps.max_freq_hz);
        if (has_op)
            printf("op_id=%u supported=%d custom=%s\n",
                   op_id, op_sup ? 1 : 0, custom_name ? custom_name : "none");
    }
    return 0;
}

static int cmd_sandbox_check(int argc, char **argv)
{
    struct xring_npu_sandbox_policy pol;
    struct xring_npu_sandbox_audit aud;
    bool json = false;
    int i, rc;

    memset(&pol, 0, sizeof(pol));
    pol.compiler_ro_mount = true;
    pol.input_ro_mount = true;
    pol.no_new_privs = true;
    pol.seccomp_zero_ioctl = true;
    pol.uid = 65534u;
    pol.gid = 65534u;
    pol.timeout_sec = 60u;
    pol.mem_limit_mib = XRING_NPU_SBX_DEFAULT_MEM_MIB;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) json = true;
        else if (strcmp(argv[i], "--allow-dev") == 0) { pol.allow_dev_ioctl = true; pol.allow_dev_mount = true; }
        else if (strcmp(argv[i], "--allow-net") == 0) pol.allow_network = true;
        else if (strcmp(argv[i], "--check-symlinks") == 0) pol.check_fs_symlinks = true;
        else if (strcmp(argv[i], "--compiler") == 0 && i + 1 < argc) pol.compiler_bin_path = argv[++i];
        else if (strcmp(argv[i], "--input") == 0 && i + 1 < argc) pol.input_model_path = argv[++i];
        else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) pol.output_nbg_path = argv[++i];
        else if (strcmp(argv[i], "--work-dir") == 0 && i + 1 < argc) pol.work_dir = argv[++i];
        else if (strcmp(argv[i], "--uid") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 10, &pol.uid) != 0) return 2;
        } else if (strcmp(argv[i], "--gid") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 10, &pol.gid) != 0) return 2;
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 10, &pol.timeout_sec) != 0) return 2;
        } else if (strcmp(argv[i], "--mem-mib") == 0 && i + 1 < argc) {
            if (parse_u32_strict(argv[++i], 10, &pol.mem_limit_mib) != 0) return 2;
        } else {
            return 2;
        }
    }
    if (!pol.compiler_bin_path || !pol.input_model_path ||
        !pol.output_nbg_path || !pol.work_dir)
        return 2;

    rc = xring_npu_sandbox_audit(&pol, &aud);
    if (json) {
        printf("{\"command\":\"sandbox-check\",\"compliant\":%s,"
               "\"violation_mask\":\"0x%x\",\"violation_count\":%u,\"first_reason\":",
               aud.compliant ? "true" : "false",
               aud.violation_mask, aud.violation_count);
        print_json_str(aud.first_reason);
        puts("}");
    } else {
        printf("sandbox compliant=%d violations=%u mask=0x%x reason=%s\n",
               aud.compliant ? 1 : 0, aud.violation_count,
               aud.violation_mask, aud.first_reason);
    }
    return (rc == 0) ? 0 : 1;
}

static int cmd_selftest(int argc, char **argv)
{
    bool json = false;
    uint32_t checks = 0u;
    struct xring_npu_nbg_synth_tensor t;
    struct xring_npu_nbg_synth_spec spec;
    struct xring_npu_nbg_parse_opts opts;
    struct xring_npu_nbg_info info;
    struct xring_npu_sandbox_policy pol;
    struct xring_npu_sandbox_audit aud;
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops mops;
    struct xring_npu_session_cfg scfg;
    struct xring_npu_session *sess = NULL;
    struct xring_npu_buf_info bi, bo;
    struct xring_npu_tensor_binding bind_in, bind_out;
    struct xring_npu_submit_req sreq;
    struct xring_npu_job_info jinfo;
    uint32_t mh = 0u;
    uint8_t *nbg = NULL;
    size_t nbg_len = 0u;
    bool released = false;
    uint8_t sha[32];
    char sha_hex[65];
    int i;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) json = true;
        else return 2;
    }

    /* 1. SHA-256 NIST empty vector + CRC-32 "123456789" check value 0xCBF43926. */
    {
        static const uint32_t kEmptySha[8] = {
            0xe3b0c442u, 0x98fc1c14u, 0x9afbf4c8u, 0x996fb924u,
            0x27ae41e4u, 0x649b934cu, 0xa495991bu, 0x7852b855u
        };
        uint32_t w_idx;
        xring_npu_sha256((const uint8_t *)"", 0u, sha);
        (void)xring_npu_hex_encode(sha, 32u, sha_hex, sizeof(sha_hex));
        if (strlen(sha_hex) != 64u)
            return 1;
        for (w_idx = 0u; w_idx < 8u; w_idx++) {
            uint32_t got = ((uint32_t)sha[w_idx * 4u] << 24) |
                           ((uint32_t)sha[w_idx * 4u + 1u] << 16) |
                           ((uint32_t)sha[w_idx * 4u + 2u] << 8) |
                           ((uint32_t)sha[w_idx * 4u + 3u]);
            if (got != kEmptySha[w_idx])
                return 1;
        }
    }
    checks++;
    if (xring_npu_crc32((const uint8_t *)"123456789", 9u) != 0xCBF43926u)
        return 1;
    checks++;

    /* 2. Synth + strict parse + 1-byte tamper rejection. */
    memset(&t, 0, sizeof(t));
    t.dim_count = 4u;
    t.dims[0] = 1u; t.dims[1] = 2u; t.dims[2] = 8u; t.dims[3] = 8u;
    t.format = XRING_NPU_FMT_INT8;
    t.quant_format = XRING_NPU_QUANT_AFFINE_ASYM;
    t.scale_f32_bits = 0x3F000000u;
    memset(&spec, 0, sizeof(spec));
    spec.network_name = "selftest_net";
    spec.core_count = 6u;
    spec.vip_sram_size = XRING_NPU_VIP_SRAM_TOTAL_BYTES;
    spec.input_count = 1u; spec.output_count = 1u;
    spec.inputs = &t; spec.outputs = &t;
    spec.embed_xcrc = true;
    if (xring_npu_nbg_synth(&spec, &nbg, &nbg_len) != 0)
        return 1;
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_NPU_NBG_F_REQUIRE_INTEGRITY;
    if (xring_npu_nbg_parse(nbg, nbg_len, &opts, &info) != 0) {
        xring_npu_free(nbg);
        return 1;
    }
    checks++;
    nbg[nbg_len - 1u] ^= 0x01u;
    if (xring_npu_nbg_parse(nbg, nbg_len, &opts, &info) != -EBADMSG) {
        xring_npu_free(nbg);
        return 1;
    }
    nbg[nbg_len - 1u] ^= 0x01u;
    checks++;

    /* 3. Mock runtime zero-copy run + R/W overlap rejection + idle release. */
    if (xring_npu_mock_dev_init(&mock) != 0) { xring_npu_free(nbg); return 1; }
    xring_npu_mock_dev_ops(&mock, &mops);
    memset(&scfg, 0, sizeof(scfg));
    scfg.ops = &mops;
    if (xring_npu_session_create(&scfg, &sess) != 0) {
        xring_npu_mock_dev_destroy(&mock); xring_npu_free(nbg); return 1;
    }
    if (xring_npu_model_load(sess, nbg, nbg_len, &opts, &mh, NULL) != 0) {
        (void)xring_npu_session_destroy(sess); xring_npu_mock_dev_destroy(&mock);
        xring_npu_free(nbg); return 1;
    }
    xring_npu_free(nbg);
    if (xring_npu_buf_map_dmabuf(sess, 10, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                 XRING_NPU_IOMMU_PROT_DEFAULT, false, &bi) != 0 ||
        xring_npu_buf_map_dmabuf(sess, 11, 4096u, XRING_NPU_MAP_FLAG_ALL,
                                 XRING_NPU_IOMMU_PROT_DEFAULT, false, &bo) != 0) {
        (void)xring_npu_session_destroy(sess); xring_npu_mock_dev_destroy(&mock); return 1;
    }
    bind_in.buf_handle = bi.handle; bind_in.offset = 0u; bind_in.length = 128u;
    bind_out.buf_handle = bi.handle; bind_out.offset = 64u; bind_out.length = 128u;
    memset(&sreq, 0, sizeof(sreq));
    sreq.model_handle = mh; sreq.perf_level = XRING_NPU_PERF_MAX;
    sreq.num_inputs = 1u; sreq.num_outputs = 1u;
    sreq.inputs = &bind_in; sreq.outputs = &bind_out;
    if (xring_npu_job_run_sync(sess, &sreq, &jinfo) != -EADDRINUSE) {
        (void)xring_npu_session_destroy(sess); xring_npu_mock_dev_destroy(&mock); return 1;
    }
    checks++;
    bind_out.buf_handle = bo.handle; bind_out.offset = 0u;
    if (xring_npu_job_run_sync(sess, &sreq, &jinfo) != 0 ||
        jinfo.voted_freq_hz != XRING_NPU_OPP4_HZ ||
        jinfo.stream_id == 0u || jinfo.task_id == 0u ||
        jinfo.fw_status != 0 || jinfo.hw_time_us == 0u) {
        (void)xring_npu_session_destroy(sess); xring_npu_mock_dev_destroy(&mock); return 1;
    }
    checks++;
    if (xring_npu_buf_unmap(sess, bi.handle) != 0 ||
        xring_npu_buf_unmap(sess, bo.handle) != 0 ||
        xring_npu_model_unload(sess, mh) != 0) {
        (void)xring_npu_session_destroy(sess); xring_npu_mock_dev_destroy(&mock); return 1;
    }
    xring_npu_mock_dev_advance_ms(&mock, 1000u);
    if (xring_npu_session_release_idle(sess, false, &released) != 0 ||
        !released || mock.open_fd_count != 0u || mock.voted_min_hz != 0u) {
        (void)xring_npu_session_destroy(sess); xring_npu_mock_dev_destroy(&mock); return 1;
    }
    checks++;
    (void)xring_npu_session_destroy(sess);
    xring_npu_mock_dev_destroy(&mock);

    /* 4. Sandbox contract allow + deny check. */
    memset(&pol, 0, sizeof(pol));
    pol.compiler_bin_path = "/opt/aot/bin/vcompiler";
    pol.input_model_path = "/opt/aot/in/model.onnx";
    pol.work_dir = "/var/cache/aot/work";
    pol.output_nbg_path = "/var/cache/aot/work/out.nb";
    pol.compiler_ro_mount = true; pol.input_ro_mount = true;
    pol.no_new_privs = true; pol.seccomp_zero_ioctl = true;
    pol.uid = 65534u; pol.gid = 65534u; pol.timeout_sec = 30u; pol.mem_limit_mib = 256u;
    if (xring_npu_sandbox_audit(&pol, &aud) != 0 || !aud.compliant)
        return 1;
    pol.allow_dev_ioctl = true;
    if (xring_npu_sandbox_audit(&pol, &aud) == 0 || aud.compliant)
        return 1;
    checks++;

    if (json) {
        printf("{\"command\":\"selftest\",\"passed\":true,\"version\":\"%s\",\"checks\":%u}\n",
               xring_npu_version_string(), checks);
    } else {
        printf("XRING_NPU_SELFTEST_PASS version=%s checks=%u\n",
               xring_npu_version_string(), checks);
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *cmd;
    int rc;

    if (argc < 2) {
        print_usage();
        return 2;
    }
    cmd = argv[1];
    if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0) {
        print_usage();
        return 0;
    }
    if (strcmp(cmd, "--version") == 0 || strcmp(cmd, "-V") == 0) {
        printf("xring-npu-ctl %s\n", xring_npu_version_string());
        return 0;
    }
    if (strcmp(cmd, "nbg-inspect") == 0)
        rc = cmd_nbg_check("nbg-inspect", false, argc - 2, argv + 2);
    else if (strcmp(cmd, "nbg-validate") == 0)
        rc = cmd_nbg_check("nbg-validate", true, argc - 2, argv + 2);
    else if (strcmp(cmd, "nbg-synth") == 0)
        rc = cmd_nbg_synth(argc - 2, argv + 2);
    else if (strcmp(cmd, "device-info") == 0)
        rc = cmd_device_info(argc - 2, argv + 2);
    else if (strcmp(cmd, "run-mock") == 0)
        rc = cmd_run_mock(argc - 2, argv + 2);
    else if (strcmp(cmd, "run-hw") == 0)
        rc = cmd_run_hw(argc - 2, argv + 2);
    else if (strcmp(cmd, "link-nbg") == 0)
        rc = cmd_link_nbg(argc - 2, argv + 2);
    else if (strcmp(cmd, "nnrt-caps") == 0)
        rc = cmd_nnrt_caps(argc - 2, argv + 2);
    else if (strcmp(cmd, "sandbox-check") == 0)
        rc = cmd_sandbox_check(argc - 2, argv + 2);
    else if (strcmp(cmd, "selftest") == 0 || strcmp(cmd, "--self-test") == 0)
        rc = cmd_selftest(argc - 2, argv + 2);
    else {
        fprintf(stderr, "Unknown command: %s\n", cmd);
        print_usage();
        return 2;
    }

    if (rc == 2)
        fprintf(stderr, "Invalid arguments for '%s'. Run 'xring-npu-ctl --help'.\n", cmd);
    return rc;
}
