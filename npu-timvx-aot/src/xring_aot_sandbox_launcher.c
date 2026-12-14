/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * xring_aot_sandbox_launcher.c - Pure open-source OHOS musl CLI launcher for
 * isolated Dual-ABI zero-ioctl AOT compilation + external .sha256 sidecar.
 *
 * Subcommands:
 *   run --worker <path> --work-dir <dir> --output <nb> [--input <spec>]
 *       [--gpu-config <cfg>] [--sidecar <path>] [--ro-dir <dir>]
 *       [--uid <u32>] [--gid <u32>] [--timeout <sec>] [--mem-mib <mib>]
 *       [--max-out-mib <mib>] [--require-landlock] [--no-vpmn] [--] [worker args...]
 *   verify-nb --input <nb> [--sidecar <path>] [--allow-any-target]
 *   seal-nb   --input <nb> [--sidecar <path>] [--allow-any-target]
 *   dump-bpf  --arch <aarch64|x86_64> --stage <pre|post>
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "xring_aot_nbg_sidecar.h"
#include "xring_aot_sandbox_seccomp.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int parse_u32(const char *s, uint32_t *out)
{
    char *end = NULL;
    unsigned long v;

    if (!s || s[0] < '0' || s[0] > '9')
        return -EINVAL;
    errno = 0;
    v = strtoul(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v > 0xFFFFFFFFul)
        return -EINVAL;
    *out = (uint32_t)v;
    return 0;
}

static void print_usage(void)
{
    fprintf(stderr,
            "Usage:\n"
            "  xring_aot_sandbox_launcher run --worker <bin> --work-dir <dir> --output <nb>\n"
            "      [--input <spec>] [--gpu-config <cfg>] [--sidecar <sha>] [--ro-dir <dir>]\n"
            "      [--uid N] [--gid N] [--timeout S] [--mem-mib M (default 16384, max 65536)]\n"
            "      [--max-out-mib M] [--require-landlock] [--no-vpmn] [--] [worker_args...]\n"
            "  xring_aot_sandbox_launcher seal-nb --input <nb> [--sidecar <sha>] [--allow-any-target]\n"
            "  xring_aot_sandbox_launcher verify-nb --input <nb> [--sidecar <sha>] [--allow-any-target]\n"
            "  xring_aot_sandbox_launcher dump-bpf --arch <aarch64|x86_64> --stage <pre|post>\n");
}

static int cmd_run(int argc, char **argv)
{
    struct xring_aot_launch_cfg cfg;
    struct xring_aot_launch_result res;
    const char *extra[XRING_AOT_MAX_EXTRA_ARGS];
    const char *envs[XRING_AOT_MAX_ENV_ENTRIES];
    const char *ro_dirs[XRING_AOT_MAX_RO_DIRS];
    uint32_t extra_n = 0u;
    uint32_t env_n = 0u;
    uint32_t ro_n = 0u;
    int i;
    int rc;

    memset(&cfg, 0, sizeof(cfg));
    cfg.uid = (uint32_t)(getuid() ? getuid() : 65534u);
    cfg.gid = (uint32_t)(getgid() ? getgid() : 65534u);
    cfg.timeout_sec = 60u;
    cfg.mem_limit_mib = XRING_AOT_DEFAULT_MEM_MIB;
    cfg.max_output_mib = XRING_AOT_MAX_FSIZE_MIB;
    cfg.check_fs_symlinks = true;
    cfg.enforce_seccomp = true;
    cfg.validate_vpmn = true;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            for (i = i + 1; i < argc; i++) {
                if (extra_n >= XRING_AOT_MAX_EXTRA_ARGS) {
                    fprintf(stderr, "ERROR: too many worker arguments\n");
                    return 2;
                }
                extra[extra_n++] = argv[i];
            }
            break;
        } else if (strcmp(argv[i], "--worker") == 0 && i + 1 < argc) {
            cfg.worker_bin_path = argv[++i];
        } else if (strcmp(argv[i], "--work-dir") == 0 && i + 1 < argc) {
            cfg.work_dir = argv[++i];
        } else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
            cfg.output_nbg_path = argv[++i];
        } else if (strcmp(argv[i], "--input") == 0 && i + 1 < argc) {
            cfg.input_spec_path = argv[++i];
        } else if (strcmp(argv[i], "--gpu-config") == 0 && i + 1 < argc) {
            cfg.gpu_config_path = argv[++i];
        } else if (strcmp(argv[i], "--sidecar") == 0 && i + 1 < argc) {
            cfg.sidecar_sha256_path = argv[++i];
        } else if (strcmp(argv[i], "--ro-dir") == 0 && i + 1 < argc) {
            if (ro_n >= XRING_AOT_MAX_RO_DIRS) {
                fprintf(stderr, "ERROR: too many --ro-dir entries\n");
                return 2;
            }
            ro_dirs[ro_n++] = argv[++i];
        } else if (strcmp(argv[i], "--require-landlock") == 0) {
            cfg.require_landlock = true;
        } else if (strcmp(argv[i], "--env") == 0 && i + 1 < argc) {
            if (env_n >= XRING_AOT_MAX_ENV_ENTRIES) {
                fprintf(stderr, "ERROR: too many --env entries\n");
                return 2;
            }
            envs[env_n++] = argv[++i];
        } else if (strcmp(argv[i], "--uid") == 0 && i + 1 < argc) {
            if (parse_u32(argv[++i], &cfg.uid) != 0) return 2;
        } else if (strcmp(argv[i], "--gid") == 0 && i + 1 < argc) {
            if (parse_u32(argv[++i], &cfg.gid) != 0) return 2;
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            if (parse_u32(argv[++i], &cfg.timeout_sec) != 0) return 2;
        } else if (strcmp(argv[i], "--mem-mib") == 0 && i + 1 < argc) {
            if (parse_u32(argv[++i], &cfg.mem_limit_mib) != 0) return 2;
        } else if (strcmp(argv[i], "--max-out-mib") == 0 && i + 1 < argc) {
            if (parse_u32(argv[++i], &cfg.max_output_mib) != 0) return 2;
        } else if (strcmp(argv[i], "--no-vpmn") == 0) {
            cfg.validate_vpmn = false;
        } else if (strcmp(argv[i], "--allow-any-target") == 0) {
            cfg.allow_any_hw_target = true;
        } else {
            fprintf(stderr, "ERROR: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }

    /* P1-24: When launching xring-timvx-aotc without an explicit worker --output, unify automatically. */
    if (cfg.worker_bin_path && cfg.output_nbg_path) {
        const char *wbase = strrchr(cfg.worker_bin_path, '/');
        bool is_aotc;
        bool has_worker_out = false;
        uint32_t k;

        wbase = wbase ? (wbase + 1) : cfg.worker_bin_path;
        is_aotc = (strcmp(wbase, "xring-timvx-aotc") == 0 ||
                   strncmp(wbase, "xring-timvx-aotc-", 17u) == 0);
        for (k = 0u; k < extra_n; k++) {
            if (strcmp(extra[k], "--output") == 0 || strcmp(extra[k], "-o") == 0 ||
                strncmp(extra[k], "--output=", 9u) == 0) {
                has_worker_out = true;
                break;
            }
        }
        if (is_aotc && !has_worker_out) {
            if (extra_n + 2u > XRING_AOT_MAX_EXTRA_ARGS) {
                fprintf(stderr, "ERROR: too many worker arguments to inject unified --output\n");
                return 2;
            }
            extra[extra_n++] = "--output";
            extra[extra_n++] = cfg.output_nbg_path;
        }
    }

    cfg.ro_lib_dir_count = ro_n;
    cfg.ro_lib_dirs = ro_n ? ro_dirs : NULL;
    cfg.extra_argc = extra_n;
    cfg.extra_argv = extra_n ? extra : NULL;
    cfg.env_count = env_n;
    cfg.envp = env_n ? envs : NULL;

    rc = xring_aot_launcher_run(&cfg, &res);
    if (rc != 0) {
        fprintf(stderr, "LAUNCHER_FAIL rc=%d exit=%d sig=%d timeout=%d landlock=%d landlock_abi=%d cleanup_rc=%d detail=%s\n",
                rc, res.exit_code, res.term_signal, res.timed_out ? 1 : 0,
                res.landlock_enforced ? 1 : 0, res.landlock_abi_available ? 1 : 0,
                res.cleanup_rc, res.error_detail);
        return 1;
    }
    printf("LAUNCHER_OK bytes=%llu sha256=%s vpmn=%d sidecar=%d landlock=%d landlock_abi=%d fresh=%d\n",
           (unsigned long long)res.output_bytes,
           res.output_sha256,
           res.vpmn_valid ? 1 : 0,
           res.sidecar_written ? 1 : 0,
           res.landlock_enforced ? 1 : 0,
           res.landlock_abi_available ? 1 : 0,
           res.output_fresh ? 1 : 0);
    return 0;
}

static int cmd_nb_op(int argc, char **argv, bool do_seal)
{
    const char *nb_path = NULL;
    const char *sc_path = NULL;
    uint32_t flags = 0u;
    struct xring_aot_nbg_summary sum;
    int i;
    int rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--input") == 0 && i + 1 < argc)
            nb_path = argv[++i];
        else if (strcmp(argv[i], "--sidecar") == 0 && i + 1 < argc)
            sc_path = argv[++i];
        else if (strcmp(argv[i], "--allow-any-target") == 0)
            flags |= XRING_AOT_NBG_F_ALLOW_ANY_TARGET;
        else {
            fprintf(stderr, "ERROR: unknown option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!nb_path) {
        print_usage();
        return 2;
    }
    rc = do_seal
        ? xring_aot_nbg_seal_sidecar(nb_path, sc_path, flags, &sum)
        : xring_aot_nbg_verify_sidecar(nb_path, sc_path, flags, &sum);
    if (rc != 0) {
        fprintf(stderr, "NBG_%s_FAIL rc=%d\n", do_seal ? "SEAL" : "VERIFY", rc);
        return 1;
    }
    printf("NBG_%s_OK ver=0x%08x hw=0x%08x name=%s bytes=%llu hdr=0x%x vip_sram=%u xcrc=(0x%x,0x%x) sha256=%s\n",
           do_seal ? "SEAL" : "VERIFY",
           sum.version, sum.hw_target, sum.network_name,
           (unsigned long long)sum.file_size, sum.header_bytes,
           sum.vip_sram_size, sum.xcrc_magic_raw, sum.xcrc_value_raw, sum.sha256_hex);
    return 0;
}

static int cmd_dump_bpf(int argc, char **argv)
{
    enum xring_aot_seccomp_arch arch = XRING_AOT_ARCH_AARCH64;
    enum xring_aot_seccomp_stage stage = XRING_AOT_STAGE_POST_EXEC;
    struct xring_bpf_insn insns[XRING_AOT_MAX_BPF_INSNS];
    size_t n = 0u;
    int i;
    int rc;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--arch") == 0 && i + 1 < argc) {
            const char *a = argv[++i];
            if (strcmp(a, "aarch64") == 0) arch = XRING_AOT_ARCH_AARCH64;
            else if (strcmp(a, "x86_64") == 0) arch = XRING_AOT_ARCH_X86_64;
            else return 2;
        } else if (strcmp(argv[i], "--stage") == 0 && i + 1 < argc) {
            const char *s = argv[++i];
            if (strcmp(s, "pre") == 0) stage = XRING_AOT_STAGE_PRE_EXEC;
            else if (strcmp(s, "post") == 0) stage = XRING_AOT_STAGE_POST_EXEC;
            else return 2;
        } else {
            return 2;
        }
    }

    rc = xring_aot_seccomp_build_bpf(arch, stage, insns, XRING_AOT_MAX_BPF_INSNS, &n);
    if (rc != 0) {
        fprintf(stderr, "DUMP_BPF_FAIL rc=%d\n", rc);
        return 1;
    }
    printf("BPF_OK arch=%s stage=%s insns=%zu\n",
           arch == XRING_AOT_ARCH_AARCH64 ? "aarch64" : "x86_64",
           stage == XRING_AOT_STAGE_PRE_EXEC ? "pre" : "post", n);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        print_usage();
        return 2;
    }
    if (strcmp(argv[1], "run") == 0)
        return cmd_run(argc, argv);
    if (strcmp(argv[1], "seal-nb") == 0)
        return cmd_nb_op(argc, argv, true);
    if (strcmp(argv[1], "verify-nb") == 0)
        return cmd_nb_op(argc, argv, false);
    if (strcmp(argv[1], "dump-bpf") == 0)
        return cmd_dump_bpf(argc, argv);

    print_usage();
    return 2;
}
