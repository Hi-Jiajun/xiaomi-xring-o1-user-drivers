/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_obs_unit.c - L1 host unit, edge-case, sanitizer (ASan/UBSan/LSan/TSan),
 * and FORTIFY_SOURCE=3 verification suite for open-batterysecret.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "obs_crypto.h"
#include "obs_engine.h"
#include "obs_sysfs.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int g_checks_passed = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            return 1;                                                            \
        }                                                                        \
        g_checks_passed++;                                                       \
    } while (0)

static int mkdir_p(const char *path)
{
    char tmp[OBS_PATH_MAX];
    size_t len = strlen(path);
    if (len == 0u || len >= sizeof(tmp)) {
        return -EINVAL;
    }
    memcpy(tmp, path, len + 1u);
    for (char *p = tmp + 1; *p != '\0'; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return -errno;
            }
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return -errno;
    }
    return 0;
}

static int write_file_create(const char *sysroot, const char *rel, const char *content)
{
    char path[OBS_PATH_MAX];
    int rc = obs_join_sysroot(path, sizeof(path), sysroot, rel);
    if (rc != 0) {
        return rc;
    }
    char dir[OBS_PATH_MAX];
    size_t plen = strlen(path);
    memcpy(dir, path, plen + 1u);
    char *slash = strrchr(dir, '/');
    if (slash) {
        *slash = '\0';
        rc = mkdir_p(dir);
        if (rc != 0) {
            return rc;
        }
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -errno;
    }
    size_t len = strlen(content);
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, content + off, len - off);
        if (w <= 0) {
            close(fd);
            return -EIO;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static int init_mock_sysfs(const char *root)
{
    static const struct {
        const char *rel;
        const char *val;
    } kInit[] = {
        { OBS_PATH_FG_AUTHENTIC, "0\n" },
        { OBS_PATH_FG_VERIFY_DIGEST, "0000000000000000000000000000000000000000000000000000000000000000\n" },
        { OBS_PATH_FG_VERIFY_SLAVE, "0\n" },
        { OBS_PATH_SUBPMIC_REAL_TYPE, "Unknown\n" },
        { OBS_PATH_SUBPMIC_ONLINE, "0\n" },
        { OBS_PATH_USB_ONLINE, "0\n" },
        { OBS_PATH_WLS_ONLINE, "0\n" },
        { OBS_PATH_PD_SVID, "0000\n" },
        { OBS_PATH_PD_ADAPTER_ID, "00000000\n" },
        { OBS_PATH_PD_CURRENT_STATE, "UNKNOWN\n" },
        { OBS_PATH_PD_IS_ADAPTER, "true\n" },
        { OBS_PATH_PD_VERIFY_PROC, "0\n" },
        { OBS_PATH_PD_VERIFIED, "0\n" },
        { OBS_PATH_PD_VDM_CMD, "0,Null\n" },
        { OBS_PATH_TYPEC_DATA_ROLE, "host [device]\n" },
        { OBS_PATH_TCPC_CAPS_INFO, "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n" },
        { OBS_PATH_THERMAL_WIRED_UA, "0\n" },
    };
    for (size_t i = 0u; i < sizeof(kInit) / sizeof(kInit[0]); ++i) {
        int rc = write_file_create(root, kInit[i].rel, kInit[i].val);
        if (rc != 0) {
            return rc;
        }
    }
    return 0;
}

typedef struct {
    uint8_t next_byte;
} det_rng_t;

static int det_rng_cb(uint8_t *buf, size_t len, void *user)
{
    det_rng_t *r = (det_rng_t *)user;
    for (size_t i = 0u; i < len; ++i) {
        buf[i] = r->next_byte++;
    }
    return 0;
}

static void noop_sleep_cb(uint32_t ms, void *user)
{
    (void)ms;
    (void)user;
}

static int test_crypto_rfc_vectors(void)
{
    uint8_t digest[OBS_SHA256_DIGEST_SIZE];
    char hex[65];

    /* FIPS 180-4 SHA-256 vectors */
    obs_sha256((const uint8_t *)"", 0u, digest);
    CHECK(obs_hex_encode(digest, sizeof(digest), hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    obs_sha256((const uint8_t *)"abc", 3u, digest);
    CHECK(obs_hex_encode(digest, sizeof(digest), hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    /* Multi-block streaming chunking check */
    const char *s56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    obs_sha256_ctx_t ctx;
    obs_sha256_init(&ctx);
    obs_sha256_update(&ctx, (const uint8_t *)s56, 7u);
    obs_sha256_update(&ctx, (const uint8_t *)(s56 + 7), 19u);
    obs_sha256_update(&ctx, (const uint8_t *)(s56 + 26), strlen(s56) - 26u);
    obs_sha256_final(&ctx, digest);
    CHECK(obs_hex_encode(digest, sizeof(digest), hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);

    /* RFC 4231 Test Case 1 */
    uint8_t k1[20];
    memset(k1, 0x0b, sizeof(k1));
    obs_hmac_sha256(k1, sizeof(k1), (const uint8_t *)"Hi There", 8u, digest);
    CHECK(obs_hex_encode(digest, sizeof(digest), hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") == 0);

    /* RFC 4231 Test Case 2 */
    obs_hmac_sha256((const uint8_t *)"Jefe", 4u,
                    (const uint8_t *)"what do ya want for nothing?", 28u, digest);
    CHECK(obs_hex_encode(digest, sizeof(digest), hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0);

    /* RFC 4231 Test Case 3 */
    uint8_t k3[20], d3[50];
    memset(k3, 0xaa, sizeof(k3));
    memset(d3, 0xdd, sizeof(d3));
    obs_hmac_sha256(k3, sizeof(k3), d3, sizeof(d3), digest);
    CHECK(obs_hex_encode(digest, sizeof(digest), hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe") == 0);

    /* RFC 4231 Test Case 4 */
    uint8_t k4[25], d4[50];
    for (size_t i = 0u; i < sizeof(k4); ++i) {
        k4[i] = (uint8_t)(i + 1u);
    }
    memset(d4, 0xcd, sizeof(d4));
    obs_hmac_sha256(k4, sizeof(k4), d4, sizeof(d4), digest);
    CHECK(obs_hex_encode(digest, sizeof(digest), hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b") == 0);

    /* RFC 4231 Test Case 6 (131-byte key > 64B SHA-256 block size) */
    uint8_t k6[131];
    memset(k6, 0xaa, sizeof(k6));
    const char *m6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    obs_hmac_sha256(k6, sizeof(k6), (const uint8_t *)m6, strlen(m6), digest);
    CHECK(obs_hex_encode(digest, sizeof(digest), hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54") == 0);

    /* RFC 4231 Test Case 7 (131-byte key + 152-byte message) */
    const char *m7 = "This is a test using a larger than block-size key and a larger "
                     "than block-size data. The key needs to be hashed before being "
                     "used by the HMAC algorithm.";
    obs_hmac_sha256(k6, sizeof(k6), (const uint8_t *)m7, strlen(m7), digest);
    CHECK(obs_hex_encode(digest, sizeof(digest), hex, sizeof(hex)) == 0);
    CHECK(strcmp(hex, "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2") == 0);

    /* Constant-time compare, secure zero, hex codecs, RNG */
    uint8_t a[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    uint8_t b[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    CHECK(obs_ct_memcmp(a, b, sizeof(a)) == 0);
    b[15] ^= 0x01u;
    CHECK(obs_ct_memcmp(a, b, sizeof(a)) != 0);
    CHECK(obs_ct_memcmp(NULL, b, 4u) < 0);
    obs_secure_zero(a, sizeof(a));
    for (size_t i = 0u; i < sizeof(a); ++i) {
        CHECK(a[i] == 0u);
    }

    uint8_t dec[4];
    CHECK(obs_hex_decode("DeAdBeEf", dec, 4u) == 0);
    CHECK(dec[0] == 0xdeu && dec[1] == 0xadu && dec[2] == 0xbeu && dec[3] == 0xefu);
    CHECK(obs_hex_decode("deadbee", dec, 4u) == -EINVAL);
    CHECK(obs_hex_decode("deadbeeg", dec, 4u) == -EINVAL);
    CHECK(obs_hex_encode(dec, 4u, hex, 8u) == -ENOSPC);

    uint32_t u32 = 0u;
    CHECK(obs_parse_hex_u32("2717", &u32) == 0 && u32 == 0x2717u);
    CHECK(obs_parse_hex_u32("  0x01020304 \n", &u32) == 0 && u32 == 0x01020304u);
    CHECK(obs_parse_hex_u32("123456789", &u32) == -EINVAL);
    CHECK(obs_parse_hex_u32("", &u32) == -EINVAL);
    CHECK(obs_parse_hex_u32("0x2717z", &u32) == -EINVAL);

    uint8_t rbuf[16];
    CHECK(obs_fill_random(rbuf, sizeof(rbuf)) == 0);
    return 0;
}

static int test_sysfs_and_parsers(const char *base_dir)
{
    char root[OBS_PATH_MAX];
    snprintf(root, sizeof(root), "%s/sysfs_edge", base_dir);
    CHECK(init_mock_sysfs(root) == 0);

    /* Path joining & traversal protection */
    char joined[OBS_PATH_MAX];
    CHECK(obs_join_sysroot(joined, sizeof(joined), "/", "/sys/test") == 0);
    CHECK(strcmp(joined, "/sys/test") == 0);
    CHECK(obs_join_sysroot(joined, sizeof(joined), "/mnt/sys///", "/sys/test") == 0);
    CHECK(strcmp(joined, "/mnt/sys/sys/test") == 0);
    CHECK(obs_join_sysroot(joined, sizeof(joined), root, "/sys/../etc/passwd") == -EINVAL);
    CHECK(obs_join_sysroot(joined, sizeof(joined), root, "relative/path") == -EINVAL);
    CHECK(obs_join_sysroot(joined, 8u, "/longprefix", "/sys/test") == -ENAMETOOLONG);

    /* Missing, empty, malformed, oversized, O_TRUNC overwrite, EACCES */
    obs_io_stats_t io;
    memset(&io, 0, sizeof(io));
    char buf[64];
    int64_t v64 = 0;

    CHECK(obs_sysfs_read_str(root, "/sys/does_not_exist", buf, sizeof(buf), &io) == -ENOENT);
    CHECK(io.read_errors == 1u);

    CHECK(write_file_create(root, "/sys/empty", "   \n\t\r") == 0);
    CHECK(obs_sysfs_read_str(root, "/sys/empty", buf, sizeof(buf), &io) == -ENODATA);

    CHECK(write_file_create(root, "/sys/bad_int", "123xyz\n") == 0);
    CHECK(obs_sysfs_read_i64(root, "/sys/bad_int", &v64, &io) == -EINVAL);

    /* Oversized >8 KiB file bounded read */
    char big_path[OBS_PATH_MAX];
    CHECK(obs_join_sysroot(big_path, sizeof(big_path), root, "/sys/big") == 0);
    int bfd = open(big_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(bfd >= 0);
    char chunk[1024];
    memset(chunk, 'A', sizeof(chunk));
    for (int i = 0; i < 10; ++i) {
        CHECK(write(bfd, chunk, sizeof(chunk)) == (ssize_t)sizeof(chunk));
    }
    close(bfd);
    size_t rlen = 0u;
    CHECK(obs_sysfs_read_raw(root, "/sys/big", buf, sizeof(buf), &rlen, &io) == 0);
    CHECK(rlen == sizeof(buf) - 1u && buf[sizeof(buf) - 1u] == '\0');

    /* O_TRUNC short overwrite over long string leaves zero trailing garbage */
    CHECK(write_file_create(root, "/sys/trunc", "12200000\n") == 0);
    CHECK(obs_sysfs_write_i64(root, "/sys/trunc", 0, &io) == 0);
    CHECK(obs_sysfs_read_i64(root, "/sys/trunc", &v64, &io) == 0 && v64 == 0);

    /* Read-only node write fails cleanly with -EACCES */
    char ro_path[OBS_PATH_MAX];
    CHECK(write_file_create(root, "/sys/ro_node", "0\n") == 0);
    CHECK(obs_join_sysroot(ro_path, sizeof(ro_path), root, "/sys/ro_node") == 0);
    CHECK(chmod(ro_path, 0444) == 0);
    CHECK(obs_sysfs_write_str(root, "/sys/ro_node", "1\n", &io) == -EACCES);
    CHECK(chmod(ro_path, 0644) == 0);

    /* TCPC caps_info parsing */
    obs_pps_caps_t caps;
    const char *sample_caps =
        "local_src_cap:\n"
        "0 5000 5000 1500\n"
        "remote_src_cap(type, vmin, vmax, ioper):\n"
        "0 5000 5000 3000\n"
        "0 9000 9000 3000\n"
        "3 3300 11000 5000\n"
        "3 3300 21000 3250\n"
        "garbage line ignored\n"
        "remote_snk_cap(type, vmin, vmax, ioper):\n"
        "3 3300 21000 5000\n";
    CHECK(obs_parse_tcpc_caps_info(sample_caps, &caps) == 0);
    CHECK(caps.has_caps_info && caps.apdo_count == 2u);
    CHECK(caps.has_div2_apdo && caps.div2_max_mv == 11000u && caps.div2_max_ma == 5000u);
    CHECK(caps.has_div4_apdo && caps.div4_max_mv == 21000u && caps.div4_max_ma == 3250u && caps.div4_max_w == 68u);

    CHECK(obs_parse_tcpc_caps_info("no_matching_header\n3 3300 21000 5000\n", &caps) == -ENODATA);

    /* Kernel MCA_QUICK_CHG_DIV4_VOLT_TH_LOW=12000: 11V-20V / 11V-21V APDOs MUST classify as DIV_4 */
    const char *caps_11v_min =
        "remote_src_cap(type, vmin, vmax, ioper)\n"
        "  3 11000 20000 3250\n"
        "  3 11000 21000 5000\n";
    CHECK(obs_parse_tcpc_caps_info(caps_11v_min, &caps) == 0);
    CHECK(caps.has_div4_apdo && caps.div4_min_mv == 11000u && caps.div4_max_mv == 21000u &&
          caps.div4_max_ma == 5000u && !caps.has_div2_apdo);

    /* Wide 3.3V-20V 2.5A APDO independently populates both DIV_4 and DIV_2 */
    const char *caps_wide_low_curr =
        "remote_src_cap(type, vmin, vmax, ioper)\n"
        "3 3300 20000 2500\n";
    CHECK(obs_parse_tcpc_caps_info(caps_wide_low_curr, &caps) == 0);
    CHECK(caps.has_div4_apdo && caps.div4_max_ma == 2500u && caps.has_div2_apdo && caps.div2_max_ma == 2500u);

    /* Keyfile parser: valid, invalid, embedded NUL, oversized */
    char kf_path[OBS_PATH_MAX + 32u];
    CHECK(snprintf(kf_path, sizeof(kf_path), "%s/valid.keys", root) < (int)sizeof(kf_path));
    const char *valid_kf =
        "# Synthetic unit test keys only\n"
        "fg_key.0 = 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n"
        "pd_slot.2.seed = 0102030405060708090a0b0c0d0e0f10\n"
        "pd_slot.2.key  = ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100\n";
    CHECK(write_file_create(root, "/valid.keys", valid_kf) == 0);
    obs_keyset_t ks;
    CHECK(obs_keyset_load_file(kf_path, &ks) == 0);
    CHECK(ks.fg_key_count == 1u && ks.pd_valid_slot_count == 1u);
    CHECK(ks.pd_slots[2].has_seed && ks.pd_slots[2].has_key);
    obs_keyset_zero(&ks);
    CHECK(ks.fg_key_count == 0u && ks.pd_valid_slot_count == 0u);

    char bad_kf_path[OBS_PATH_MAX + 32u];
    CHECK(snprintf(bad_kf_path, sizeof(bad_kf_path), "%s/bad.keys", root) < (int)sizeof(bad_kf_path));
    CHECK(write_file_create(root, "/bad.keys", "fg_key.0 = short\n") == 0);
    CHECK(obs_keyset_load_file(bad_kf_path, &ks) == -EINVAL);
    CHECK(ks.fg_key_count == 0u);

    /* Embedded NUL byte inside keyfile MUST be rejected */
    char nul_kf[OBS_PATH_MAX + 32u];
    CHECK(snprintf(nul_kf, sizeof(nul_kf), "%s/nul.keys", root) < (int)sizeof(nul_kf));
    int nfd = open(nul_kf, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(nfd >= 0);
    const char nul_data[] = "fg_key.0 = 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n\0bad\n";
    CHECK(write(nfd, nul_data, sizeof(nul_data) - 1u) == (ssize_t)(sizeof(nul_data) - 1u));
    close(nfd);
    CHECK(obs_keyset_load_file(nul_kf, &ks) == -EINVAL);

    /* Oversized >32 KiB keyfile rejected with -EFBIG */
    char huge_kf[OBS_PATH_MAX + 32u];
    CHECK(snprintf(huge_kf, sizeof(huge_kf), "%s/huge.keys", root) < (int)sizeof(huge_kf));
    int hfd = open(huge_kf, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    CHECK(hfd >= 0);
    char comment_line[128];
    memset(comment_line, '#', sizeof(comment_line) - 1u);
    comment_line[sizeof(comment_line) - 1u] = '\n';
    for (int i = 0; i < 300; ++i) {
        CHECK(write(hfd, comment_line, sizeof(comment_line)) == (ssize_t)sizeof(comment_line));
    }
    close(hfd);
    CHECK(obs_keyset_load_file(huge_kf, &ks) == -EFBIG);

    /* Uevent filter */
    const char uev_usb[] = "ACTION=change\0SUBSYSTEM=power_supply\0POWER_SUPPLY_NAME=usb\0";
    const char uev_wls[] = "ACTION=change\0SUBSYSTEM=power_supply\0POWER_SUPPLY_NAME=wireless\0";
    const char uev_bat_chg[] = "ACTION=change\0SUBSYSTEM=power_supply\0POWER_SUPPLY_NAME=battery\0";
    const char uev_bat_mca[] =
        "ACTION=change\0DEVPATH=/devices/platform/mca_business_battery/power_supply/battery\0"
        "SUBSYSTEM=power_supply\0POWER_SUPPLY_NAME=battery\0";
    const char uev_bat_subpmic[] =
        "ACTION=change\0DEVPATH=/devices/platform/soc/subpmic/power_supply/battery\0"
        "SUBSYSTEM=power_supply\0POWER_SUPPLY_NAME=battery\0";
    const char uev_bat_add[] =
        "ACTION=add\0DEVPATH=/devices/platform/mca_business_battery/power_supply/battery\0"
        "SUBSYSTEM=power_supply\0POWER_SUPPLY_NAME=battery\0";
    const char uev_typec[] = "ACTION=change\0SUBSYSTEM=typec\0DATA_ROLE=dfp\0";
    const char uev_input[] = "ACTION=change\0SUBSYSTEM=input\0DEVPATH=/devices/input0\0";
    CHECK(obs_uevent_is_relevant(uev_usb, sizeof(uev_usb)));
    CHECK(obs_uevent_is_relevant(uev_wls, sizeof(uev_wls)));
    CHECK(!obs_uevent_is_relevant(uev_bat_chg, sizeof(uev_bat_chg)));
    CHECK(!obs_uevent_is_relevant(uev_bat_mca, sizeof(uev_bat_mca)));
    CHECK(!obs_uevent_is_relevant(uev_bat_subpmic, sizeof(uev_bat_subpmic)));
    CHECK(obs_uevent_is_relevant(uev_bat_add, sizeof(uev_bat_add)));
    CHECK(obs_uevent_is_relevant(uev_typec, sizeof(uev_typec)));
    CHECK(!obs_uevent_is_relevant(uev_input, sizeof(uev_input)));
    CHECK(!obs_uevent_is_relevant(NULL, 0u));
    return 0;
}

typedef struct {
    char root[OBS_PATH_MAX];
    uint8_t fg_key[OBS_SHA256_DIGEST_SIZE];
    uint8_t pd_key[OBS_SHA256_DIGEST_SIZE];
    uint32_t adapter_id;
    bool corrupt_fg;
    bool corrupt_pd;
    bool nak_cmd4;
    bool nak_cmd6;
    bool reject_cmd8;
    uint32_t delay_snk_ready_ticks;
    bool saw_cmd7;
    bool saw_cmd6;
    bool saw_cmd8;
    bool saw_device_role;
    int vdm_seq[16];
    size_t vdm_seq_len;
    volatile int stop;
} mock_kernel_ctx_t;

static int write_file_atomic(const char *sysroot, const char *rel, const char *content)
{
    char path[OBS_PATH_MAX];
    char tmp_path[OBS_PATH_MAX + 16u];
    int rc = obs_join_sysroot(path, sizeof(path), sysroot, rel);
    if (rc != 0) {
        return rc;
    }
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.mocktmp", path);
    if (n <= 0 || (size_t)n >= sizeof(tmp_path)) {
        return -ENAMETOOLONG;
    }
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        return -errno;
    }
    size_t len = strlen(content);
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, content + off, len - off);
        if (w <= 0) {
            close(fd);
            (void)unlink(tmp_path);
            return -EIO;
        }
        off += (size_t)w;
    }
    close(fd);
    if (rename(tmp_path, path) != 0) {
        int err = -errno;
        (void)unlink(tmp_path);
        return err;
    }
    return 0;
}

static void *mock_kernel_responder(void *arg)
{
    mock_kernel_ctx_t *ctx = (mock_kernel_ctx_t *)arg;
    char last_fg[128] = "";
    char last_vdm[128] = "";
    uint32_t ticks = 0u;
    bool flipped_snk_ready = false;

    while (!__atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE)) {
        char buf[128];
        ticks++;
        if (ctx->delay_snk_ready_ticks > 0u && !flipped_snk_ready &&
            ticks >= ctx->delay_snk_ready_ticks) {
            flipped_snk_ready = true;
            (void)write_file_atomic(ctx->root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n");
        }

        /* Watch data_role to guarantee "device" is NEVER written */
        if (obs_sysfs_read_str(ctx->root, OBS_PATH_TYPEC_DATA_ROLE, buf, sizeof(buf), NULL) == 0) {
            if (strcmp(buf, "device") == 0) {
                ctx->saw_device_role = true;
            } else if (strcmp(buf, "host") == 0) {
                (void)write_file_atomic(ctx->root, OBS_PATH_TYPEC_DATA_ROLE, "[host] device\n");
            }
        }

        /* Watch FG verify_digest */
        if (obs_sysfs_read_str(ctx->root, OBS_PATH_FG_VERIFY_DIGEST, buf, sizeof(buf), NULL) == 0 &&
            strlen(buf) == 64u && strcmp(buf, last_fg) != 0) {
            uint8_t chal[OBS_FG_CHALLENGE_SIZE];
            if (obs_hex_decode(buf, chal, sizeof(chal)) == 0) {
                uint8_t resp[OBS_SHA256_DIGEST_SIZE];
                obs_hmac_sha256(ctx->fg_key, sizeof(ctx->fg_key), chal, sizeof(chal), resp);
                if (ctx->corrupt_fg) {
                    resp[0] ^= 0xffu;
                }
                char resp_hex[65];
                if (obs_hex_encode(resp, sizeof(resp), resp_hex, sizeof(resp_hex)) == 0) {
                    snprintf(last_fg, sizeof(last_fg), "%s", resp_hex);
                    char line[80];
                    snprintf(line, sizeof(line), "%s\n", resp_hex);
                    (void)write_file_atomic(ctx->root, OBS_PATH_FG_VERIFY_DIGEST, line);
                }
            }
        }

        /* Watch PD request_vdm_cmd */
        if (obs_sysfs_read_str(ctx->root, OBS_PATH_PD_VDM_CMD, buf, sizeof(buf), NULL) == 0 &&
            strcmp(buf, last_vdm) != 0) {
            if (strncmp(buf, "1,null", 6u) == 0) {
                snprintf(last_vdm, sizeof(last_vdm), "1,00000102");
                (void)write_file_atomic(ctx->root, OBS_PATH_PD_VDM_CMD, "1,00000102\n");
            } else if (strncmp(buf, "2,null", 6u) == 0) {
                snprintf(last_vdm, sizeof(last_vdm), "2,0000001e");
                (void)write_file_atomic(ctx->root, OBS_PATH_PD_VDM_CMD, "2,0000001e\n");
            } else if (strncmp(buf, "3,null", 6u) == 0) {
                snprintf(last_vdm, sizeof(last_vdm), "3,00004e20");
                (void)write_file_atomic(ctx->root, OBS_PATH_PD_VDM_CMD, "3,00004e20\n");
            } else if (strncmp(buf, "4,", 2u) == 0 && strcmp(buf, "4,Null") != 0) {
                if (ctx->nak_cmd4) {
                    snprintf(last_vdm, sizeof(last_vdm), "104,Null");
                    (void)write_file_atomic(ctx->root, OBS_PATH_PD_VDM_CMD, "104,Null\n");
                } else {
                    snprintf(last_vdm, sizeof(last_vdm), "4,Null");
                    (void)write_file_atomic(ctx->root, OBS_PATH_PD_VDM_CMD, "4,Null\n");
                }
            } else if (strncmp(buf, "5,", 2u) == 0 && strlen(buf + 2) == 32u) {
                uint8_t chal[OBS_PD_CHALLENGE_SIZE];
                if (obs_hex_decode(buf + 2, chal, sizeof(chal)) == 0) {
                    uint8_t msg[OBS_PD_AUTH_MSG_SIZE];
                    memcpy(msg, chal, OBS_PD_CHALLENGE_SIZE);
                    msg[16] = (uint8_t)((ctx->adapter_id >> 24) & 0xffu);
                    msg[17] = (uint8_t)((ctx->adapter_id >> 16) & 0xffu);
                    msg[18] = (uint8_t)((ctx->adapter_id >> 8) & 0xffu);
                    msg[19] = (uint8_t)(ctx->adapter_id & 0xffu);
                    uint8_t mac[OBS_SHA256_DIGEST_SIZE];
                    obs_hmac_sha256(ctx->pd_key, sizeof(ctx->pd_key), msg, sizeof(msg), mac);
                    if (ctx->corrupt_pd) {
                        mac[3] ^= 0x5au;
                    }
                    char mhex[33];
                    if (obs_hex_encode(mac, OBS_PD_DIGEST_CMP_SIZE, mhex, sizeof(mhex)) == 0) {
                        snprintf(last_vdm, sizeof(last_vdm), "5,%s", mhex);
                        char line[64];
                        snprintf(line, sizeof(line), "5,%s\n", mhex);
                        (void)write_file_atomic(ctx->root, OBS_PATH_PD_VDM_CMD, line);
                    }
                }
            } else if (strncmp(buf, "8,", 2u) == 0) {
                ctx->saw_cmd8 = true;
                if (ctx->vdm_seq_len < 16u) {
                    ctx->vdm_seq[ctx->vdm_seq_len++] = 8;
                }
                if (ctx->reject_cmd8) {
                    snprintf(last_vdm, sizeof(last_vdm), "8,0");
                    (void)write_file_atomic(ctx->root, OBS_PATH_PD_VDM_CMD, "8,0\n");
                } else {
                    snprintf(last_vdm, sizeof(last_vdm), "8,1");
                    (void)write_file_atomic(ctx->root, OBS_PATH_PD_VDM_CMD, "8,1\n");
                }
            } else if (strcmp(buf, "7,01000000") == 0) {
                ctx->saw_cmd7 = true;
                if (ctx->vdm_seq_len < 16u) {
                    ctx->vdm_seq[ctx->vdm_seq_len++] = 7;
                }
                snprintf(last_vdm, sizeof(last_vdm), "7,Null");
                (void)write_file_atomic(ctx->root, OBS_PATH_PD_VDM_CMD, "7,Null\n");
            } else if (strcmp(buf, "6,01000000") == 0) {
                ctx->saw_cmd6 = true;
                if (ctx->vdm_seq_len < 16u) {
                    ctx->vdm_seq[ctx->vdm_seq_len++] = 6;
                }
                if (ctx->nak_cmd6) {
                    snprintf(last_vdm, sizeof(last_vdm), "106,Null");
                    (void)write_file_atomic(ctx->root, OBS_PATH_PD_VDM_CMD, "106,Null\n");
                } else {
                    snprintf(last_vdm, sizeof(last_vdm), "6,Null");
                    (void)write_file_atomic(ctx->root, OBS_PATH_PD_VDM_CMD, "6,Null\n");
                }
            }
        }

        struct timespec ts = { 0, 1000000L }; /* 1ms */
        nanosleep(&ts, NULL);
    }
    return NULL;
}

static int test_engine_state_machines(const char *base_dir)
{
    /* Pure OCP math checks */
    CHECK(obs_calc_ocp_guarded_fcc_ma(3000u, 800u, 15600u) == 11200u);
    CHECK(obs_calc_ocp_guarded_fcc_ma(3250u, 800u, 15600u) == 12200u);
    CHECK(obs_calc_ocp_guarded_fcc_ma(4000u, 800u, 15600u) == 15200u);
    CHECK(obs_calc_ocp_guarded_fcc_ma(4199u, 800u, 15600u) == 15600u);
    CHECK(obs_calc_ocp_guarded_fcc_ma(500u, 800u, 15600u) == 2000u);

    /* 1. FG soft bypass + strict missing key */
    char root[OBS_PATH_MAX];
    snprintf(root, sizeof(root), "%s/eng_fg", base_dir);
    CHECK(init_mock_sysfs(root) == 0);

    obs_config_t cfg;
    obs_config_init_defaults(&cfg);
    cfg.sysroot = root;
    cfg.fg_digest_wait_ms = 5u;
    cfg.vdm_poll_interval_ms = 2u;
    cfg.dr_swap_poll_interval_ms = 2u;
    det_rng_t rng = { 0x11u };
    cfg.rng_fn = det_rng_cb;
    cfg.rng_user = &rng;
    cfg.sleep_ms_fn = noop_sleep_cb;

    obs_engine_t eng;
    cfg.fg_mode = OBS_FG_MODE_STRICT_HMAC;
    obs_engine_init(&eng, &cfg, NULL);
    CHECK(obs_engine_ensure_fg_auth(&eng) == -EACCES);
    CHECK(eng.st.fg_auth_fail_count == 1u && !eng.st.fg_auth_done);
    obs_engine_destroy(&eng);

    cfg.fg_mode = OBS_FG_MODE_AUTO;
    obs_engine_init(&eng, &cfg, NULL);
    CHECK(obs_engine_startup(&eng) == 0);
    int64_t v = -1;
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_FG_AUTHENTIC, &v, NULL) == 0 && v == 1);
    CHECK(eng.st.fg_auth_soft_count == 1u && eng.st.fg_auth_done);
    obs_engine_destroy(&eng);

    /* 2. FG HMAC + Xiaomi 0x2717 keyed handshake via responder thread */
    mock_kernel_ctx_t mk;
    memset(&mk, 0, sizeof(mk));
    snprintf(mk.root, sizeof(mk.root), "%s/eng_mi_keyed", base_dir);
    CHECK(init_mock_sysfs(mk.root) == 0);
    for (size_t i = 0u; i < 32u; ++i) {
        mk.fg_key[i] = (uint8_t)(0xa0u + i);
        mk.pd_key[i] = (uint8_t)(0x50u + i);
    }
    mk.adapter_id = 0x27170090u;

    CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_SVID, "2717\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_ADAPTER_ID, "27170090\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);

    pthread_t tid;
    CHECK(pthread_create(&tid, NULL, mock_kernel_responder, &mk) == 0);

    obs_keyset_t ks;
    obs_keyset_zero(&ks);
    memcpy(ks.fg_keys[0], mk.fg_key, 32u);
    ks.fg_key_valid[0] = true;
    ks.fg_key_count = 1u;
    memset(ks.pd_slots[1].seed, 0x33, OBS_PD_SEED_SIZE);
    memcpy(ks.pd_slots[1].key, mk.pd_key, 32u);
    ks.pd_slots[1].has_seed = true;
    ks.pd_slots[1].has_key = true;
    ks.pd_valid_slot_count = 1u;

    obs_config_init_defaults(&cfg);
    cfg.sysroot = mk.root;
    cfg.fg_mode = OBS_FG_MODE_STRICT_HMAC;
    cfg.fg_digest_wait_ms = 20u;
    cfg.vdm_poll_interval_ms = 5u;
    cfg.dr_swap_poll_interval_ms = 5u;
    cfg.forced_pd_slot = 1;
    cfg.rng_fn = det_rng_cb;
    cfg.rng_user = &rng;

    obs_engine_init(&eng, &cfg, &ks);
    CHECK(obs_engine_startup(&eng) == 0);
    CHECK(eng.st.fg_auth_hmac_count == 1u);
    CHECK(eng.st.last_action == OBS_ACT_MI_VDM_KEYED_OK);
    CHECK(eng.st.mi_vdm_keyed_ok_count == 1u);
    CHECK(eng.st.mi_cmd8_skipped_count == 1u);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
    obs_engine_destroy(&eng);

    __atomic_store_n(&mk.stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, NULL);
    CHECK(mk.saw_cmd7 && mk.saw_cmd6 && !mk.saw_cmd8 && !mk.saw_device_role);

    /* 3. Xiaomi 0x2717 zero-key probe cmd=4 NAK safe abort */
    memset(&mk, 0, sizeof(mk));
    snprintf(mk.root, sizeof(mk.root), "%s/eng_mi_nak", base_dir);
    CHECK(init_mock_sysfs(mk.root) == 0);
    mk.nak_cmd4 = true;
    CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_SVID, "2717\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);

    CHECK(pthread_create(&tid, NULL, mock_kernel_responder, &mk) == 0);
    obs_config_init_defaults(&cfg);
    cfg.sysroot = mk.root;
    cfg.vdm_poll_interval_ms = 5u;
    cfg.dr_swap_poll_interval_ms = 5u;
    obs_engine_init(&eng, &cfg, NULL);
    CHECK(obs_engine_startup(&eng) == -EACCES);
    CHECK(eng.st.last_action == OBS_ACT_MI_VDM_CMD4_NAK);
    CHECK(eng.st.mi_cmd4_nak_count == 1u);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
    obs_engine_destroy(&eng);
    __atomic_store_n(&mk.stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, NULL);

    /* 4. Generic PPS: 100W uncapped, 65W -800mA OCP guard + stricter cap + unplug restore, 11V DIV_2, late upgrade */
    snprintf(root, sizeof(root), "%s/eng_pps", base_dir);
    CHECK(init_mock_sysfs(root) == 0);
    obs_config_init_defaults(&cfg);
    cfg.sysroot = root;
    cfg.sleep_ms_fn = noop_sleep_cb;
    obs_engine_init(&eng, &cfg, NULL);
    CHECK(obs_engine_startup(&eng) == 0);

    /* 4a: 100W 5A generic PPS (first enumerates as USB_PD, then upgrades to PD_PPS) */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "USB_PD\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_FIXED_PD_UNBLOCK);

    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                            "remote_src_cap(type, vmin, vmax, ioper):\n3 3300 21000 5000\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_FULL);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);

    /* Unplug */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "0\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_DISCONNECTED);

    /* 4b: 65W 3250mA generic PPS -> -800mA FCC (12200000 uA) + unplug restore */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                            "remote_src_cap(type, vmin, vmax, ioper):\n3 3300 21000 3250\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);

    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "0\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);

    /* 4c: Stricter existing thermal cap (8000000 uA) MUST NOT be raised */
    CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "8000000\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
    CHECK(eng.st.ocp_stricter_kept_count == 1u);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 8000000);

    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "0\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);

    /* 4d: 11V/5A DIV_2-only generic PPS -> verify_process=0, verified=0 */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                            "remote_src_cap(type, vmin, vmax, ioper):\n3 3300 11000 5000\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_PPS_DIV2_UNBLOCK);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);

    /* 4e: verify_process==1 race deferral */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "0\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "1\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_BUSY_DEFER);

    /* 4f: 65W OCP fail-safe when wired_chg_curr is unwritable -> refuses DIV_4, unblocks DIV_2 */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "0\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                            "remote_src_cap(type, vmin, vmax, ioper):\n3 3300 21000 3250\n") == 0);
    char therm_path[OBS_PATH_MAX];
    CHECK(obs_join_sysroot(therm_path, sizeof(therm_path), root, OBS_PATH_THERMAL_WIRED_UA) == 0);
    CHECK(chmod(therm_path, 0444) == 0);
    CHECK(obs_engine_on_event(&eng) == -EACCES);
    CHECK(eng.st.last_action == OBS_ACT_PPS_DIV2_UNBLOCK);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
    CHECK(chmod(therm_path, 0644) == 0);

    /* 4g: 65W OCP rollback if verified write fails -> wired_chg_curr restored to 0 */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "0\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    char ver_path[OBS_PATH_MAX];
    CHECK(obs_join_sysroot(ver_path, sizeof(ver_path), root, OBS_PATH_PD_VERIFIED) == 0);
    CHECK(chmod(ver_path, 0444) == 0);
    CHECK(obs_engine_on_event(&eng) == -EACCES);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
    CHECK(!eng.st.ocp_guard_active);
    CHECK(chmod(ver_path, 0644) == 0);

    /* 4h: Restart resilience - verified already 1 on 65W 3250mA generic PPS still applies OCP guard */
    obs_engine_destroy(&eng);
    CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "1\n") == 0);
    obs_engine_init(&eng, &cfg, NULL);
    CHECK(obs_engine_startup(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
    obs_engine_destroy(&eng);

    /* 4i: Kernel sic_init_fcc survival (6600000 pre-auth kept -> kernel raises to 15600000 -> enforced to 12200000;
     *     and disconnect after pre-auth 12400000 clears to 0, never restoring stale 12400000) */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "6600000\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                            "remote_src_cap(type, vmin, vmax, ioper)\n3 11000 20000 3250\n") == 0);
    obs_engine_init(&eng, &cfg, NULL);
    CHECK(obs_engine_startup(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
    CHECK(eng.st.ocp_stricter_kept_count == 1u);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 6600000);
    /* Simulate mca_charger_thermal raising sic_init_fcc from 6600mA -> 15600mA on PD_VERIFY */
    CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
    CHECK(eng.st.ocp_guard_active);
    /* Disconnect MUST write 0 cleanly */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "0\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);

    /* Disconnect after pre-auth 12400000 (kernel 67W sic_init_fcc) MUST also clear to 0 */
    CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "12400000\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "0\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);

    /* 4j: Late caps_info DIV_4 population after PPS_DIV2_UNBLOCK + "PD" real_type alias */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                            "remote_src_cap(type, vmin, vmax, ioper)\n0 5000 5000 3000\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_FIXED_PD_UNBLOCK);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_PPS_DIV2_UNBLOCK);
    CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                            "remote_src_cap(type, vmin, vmax, ioper)\n3 11000 21000 5000\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_FULL);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
    obs_engine_destroy(&eng);

    /* 5. Corrupted FG HMAC & corrupted PD HMAC & cmd=6 NAK fail-closed */
    memset(&mk, 0, sizeof(mk));
    snprintf(mk.root, sizeof(mk.root), "%s/eng_mi_corrupt", base_dir);
    CHECK(init_mock_sysfs(mk.root) == 0);
    for (size_t i = 0u; i < 32u; ++i) {
        mk.fg_key[i] = (uint8_t)(0x10u + i);
        mk.pd_key[i] = (uint8_t)(0x20u + i);
    }
    mk.adapter_id = 0x27170091u;
    mk.corrupt_fg = true;
    mk.corrupt_pd = true;
    CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_SVID, "2717\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_ADAPTER_ID, "27170091\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
    CHECK(pthread_create(&tid, NULL, mock_kernel_responder, &mk) == 0);

    obs_keyset_zero(&ks);
    memcpy(ks.fg_keys[0], mk.fg_key, 32u);
    ks.fg_key_valid[0] = true;
    ks.fg_key_count = 1u;
    memset(ks.pd_slots[0].seed, 0x44, OBS_PD_SEED_SIZE);
    memcpy(ks.pd_slots[0].key, mk.pd_key, 32u);
    ks.pd_slots[0].has_seed = true;
    ks.pd_slots[0].has_key = true;
    ks.pd_valid_slot_count = 1u;

    obs_config_init_defaults(&cfg);
    cfg.sysroot = mk.root;
    cfg.fg_mode = OBS_FG_MODE_STRICT_HMAC;
    cfg.fg_digest_wait_ms = 20u;
    cfg.vdm_poll_interval_ms = 5u;
    cfg.dr_swap_poll_interval_ms = 5u;
    cfg.forced_pd_slot = 0;
    obs_engine_init(&eng, &cfg, &ks);
    CHECK(obs_engine_startup(&eng) == -EACCES);
    CHECK(!eng.st.fg_auth_done && eng.st.fg_auth_fail_count >= 1u);
    CHECK(eng.st.last_action == OBS_ACT_MI_VDM_FAILED);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_FG_AUTHENTIC, &v, NULL) == 0 && v == 0);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
    obs_engine_destroy(&eng);
    __atomic_store_n(&mk.stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, NULL);
    CHECK(!mk.saw_cmd7 && !mk.saw_cmd6);

    /* 5b: cmd=6 NAK fail-closed in zero-key probe */
    memset(&mk, 0, sizeof(mk));
    snprintf(mk.root, sizeof(mk.root), "%s/eng_mi_nak6", base_dir);
    CHECK(init_mock_sysfs(mk.root) == 0);
    mk.nak_cmd6 = true;
    mk.adapter_id = 0x27170092u;
    CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_SVID, "2717\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_ADAPTER_ID, "27170092\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
    CHECK(pthread_create(&tid, NULL, mock_kernel_responder, &mk) == 0);

    obs_config_init_defaults(&cfg);
    cfg.sysroot = mk.root;
    cfg.vdm_poll_interval_ms = 5u;
    cfg.dr_swap_poll_interval_ms = 5u;
    obs_engine_init(&eng, &cfg, NULL);
    CHECK(obs_engine_startup(&eng) == -EACCES);
    CHECK(eng.st.last_action == OBS_ACT_MI_VDM_FAILED);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
    obs_engine_destroy(&eng);
    __atomic_store_n(&mk.stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, NULL);
    CHECK(mk.saw_cmd7 && mk.saw_cmd6);

    /* 6. Transient current_state (SNK_TRANSITION_SINK -> SNK_Ready) bounded wait + 90W restart resilience */
    memset(&mk, 0, sizeof(mk));
    snprintf(mk.root, sizeof(mk.root), "%s/eng_mi_trans", base_dir);
    CHECK(init_mock_sysfs(mk.root) == 0);
    mk.adapter_id = 0x27170093u;
    mk.delay_snk_ready_ticks = 15u; /* flips current_state to SNK_Ready after ~15ms */
    CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_SVID, "2717\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_ADAPTER_ID, "27170093\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_CURRENT_STATE, "SNK_TRANSITION_SINK\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
    CHECK(pthread_create(&tid, NULL, mock_kernel_responder, &mk) == 0);

    obs_config_init_defaults(&cfg);
    cfg.sysroot = mk.root;
    cfg.vdm_poll_interval_ms = 5u;
    cfg.dr_swap_poll_interval_ms = 5u;
    obs_engine_init(&eng, &cfg, NULL);
    CHECK(obs_engine_startup(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_MI_VDM_PROBE_OK);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
    obs_engine_destroy(&eng);
    __atomic_store_n(&mk.stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, NULL);

    /* Restart while 0x2717 already verified (request_vdm_cmd=6,Null): zero VDM writes, MI_ALREADY_VERIFIED */
    obs_engine_init(&eng, &cfg, NULL);
    CHECK(obs_engine_startup(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_MI_ALREADY_VERIFIED);
    CHECK(eng.io.write_ops == 0u);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
    obs_engine_destroy(&eng);

    /* 7. --reverse-auth: exact wire order (6->8->7), "8,0" reject fail-closed, and zero-key fail-closed */
    memset(&mk, 0, sizeof(mk));
    snprintf(mk.root, sizeof(mk.root), "%s/eng_mi_rev", base_dir);
    CHECK(init_mock_sysfs(mk.root) == 0);
    for (size_t i = 0u; i < 32u; ++i) {
        mk.pd_key[i] = (uint8_t)(0x70u + i);
    }
    mk.adapter_id = 0x27170094u;
    CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_SVID, "2717\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_ADAPTER_ID, "27170094\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);

    /* 7a: --reverse-auth without external key MUST fail closed */
    obs_config_init_defaults(&cfg);
    cfg.sysroot = mk.root;
    cfg.reverse_authentication = true;
    cfg.mi_probe_zero_key = true;
    cfg.sleep_ms_fn = noop_sleep_cb;
    obs_engine_init(&eng, &cfg, NULL);
    CHECK(obs_engine_startup(&eng) == -EACCES);
    CHECK(eng.st.last_action == OBS_ACT_MI_VDM_FAILED);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
    obs_engine_destroy(&eng);

    /* 7b: --reverse-auth with key follows exact stock order cmd=6 -> cmd=8 -> cmd=7 */
    obs_keyset_zero(&ks);
    memset(ks.pd_slots[0].seed, 0x55, OBS_PD_SEED_SIZE);
    memcpy(ks.pd_slots[0].key, mk.pd_key, 32u);
    ks.pd_slots[0].has_seed = true;
    ks.pd_slots[0].has_key = true;
    ks.pd_valid_slot_count = 1u;

    CHECK(pthread_create(&tid, NULL, mock_kernel_responder, &mk) == 0);
    obs_config_init_defaults(&cfg);
    cfg.sysroot = mk.root;
    cfg.reverse_authentication = true;
    cfg.vdm_poll_interval_ms = 5u;
    cfg.dr_swap_poll_interval_ms = 5u;
    cfg.forced_pd_slot = 0;
    obs_engine_init(&eng, &cfg, &ks);
    CHECK(obs_engine_startup(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_MI_VDM_KEYED_OK);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
    obs_engine_destroy(&eng);
    __atomic_store_n(&mk.stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, NULL);
    CHECK(mk.vdm_seq_len == 3u && mk.vdm_seq[0] == 6 && mk.vdm_seq[1] == 8 && mk.vdm_seq[2] == 7);

    /* 7c: --reverse-auth with adapter reply "8,0" MUST fail closed */
    mk.stop = 0;
    mk.reject_cmd8 = true;
    mk.vdm_seq_len = 0u;
    CHECK(write_file_create(mk.root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
    CHECK(pthread_create(&tid, NULL, mock_kernel_responder, &mk) == 0);
    obs_engine_init(&eng, &cfg, &ks);
    CHECK(obs_engine_startup(&eng) == -EACCES);
    CHECK(eng.st.last_action == OBS_ACT_MI_VDM_FAILED);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
    obs_engine_destroy(&eng);
    __atomic_store_n(&mk.stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, NULL);

    /* 8. Late svid=0x2717 arrival after premature generic-PPS OCP guard releases cap and runs 90W VDM */
    memset(&mk, 0, sizeof(mk));
    snprintf(mk.root, sizeof(mk.root), "%s/eng_late_2717", base_dir);
    CHECK(init_mock_sysfs(mk.root) == 0);
    mk.adapter_id = 0x27170095u;
    CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_SVID, "0000\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_ADAPTER_ID, "27170095\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
    CHECK(write_file_create(mk.root, OBS_PATH_TCPC_CAPS_INFO,
                            "remote_src_cap(type, vmin, vmax, ioper)\n3 3300 21000 3250\n") == 0);
    CHECK(pthread_create(&tid, NULL, mock_kernel_responder, &mk) == 0);

    obs_config_init_defaults(&cfg);
    cfg.sysroot = mk.root;
    cfg.vdm_poll_interval_ms = 5u;
    cfg.dr_swap_poll_interval_ms = 5u;
    obs_engine_init(&eng, &cfg, NULL);
    CHECK(obs_engine_startup(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
    /* Discover SVIDs completes -> 0x2717 exposed */
    CHECK(write_file_create(mk.root, OBS_PATH_PD_SVID, "2717\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_MI_VDM_PROBE_OK);
    CHECK(!eng.st.ocp_guard_active);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
    CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
    obs_engine_destroy(&eng);
    __atomic_store_n(&mk.stop, 1, __ATOMIC_RELEASE);
    pthread_join(tid, NULL);
    CHECK(mk.saw_cmd7 && mk.saw_cmd6);

    return 0;
}

typedef struct {
    char base_dir[OBS_PATH_MAX];
    int tid_idx;
    int err;
} tsan_worker_arg_t;

static void *tsan_stress_worker(void *arg)
{
    tsan_worker_arg_t *w = (tsan_worker_arg_t *)arg;
    char root[OBS_PATH_MAX + 32u];
    int rn = snprintf(root, sizeof(root), "%s/tsan_t%d", w->base_dir, w->tid_idx);
    if (rn <= 0 || (size_t)rn >= sizeof(root) || init_mock_sysfs(root) != 0) {
        w->err = 1;
        return NULL;
    }

    uint8_t key[32];
    memset(key, (uint8_t)(0x40 + w->tid_idx), sizeof(key));
    uint8_t msg[20];
    memset(msg, (uint8_t)(0x80 + w->tid_idx), sizeof(msg));
    uint8_t mac[32];

    for (int i = 0; i < 64; ++i) {
        obs_hmac_sha256(key, sizeof(key), msg, sizeof(msg), mac);
        obs_pps_caps_t caps;
        (void)obs_parse_tcpc_caps_info(
            "remote_src_cap(type, vmin, vmax, ioper):\n3 3300 21000 3250\n", &caps);
        if (!caps.has_div4_apdo || caps.div4_max_ma != 3250u) {
            w->err = 2;
            return NULL;
        }
    }

    obs_config_t cfg;
    obs_config_init_defaults(&cfg);
    cfg.sysroot = root;
    cfg.sleep_ms_fn = noop_sleep_cb;
    obs_engine_t eng;
    obs_engine_init(&eng, &cfg, NULL);
    if (obs_engine_startup(&eng) != 0 || !eng.st.fg_auth_done) {
        w->err = 3;
    }
    obs_engine_destroy(&eng);
    return NULL;
}

static volatile sig_atomic_t g_test_pipe_wr = -1;
static void test_sigusr1_handler(int signo)
{
    (void)signo;
    int fd = (int)g_test_pipe_wr;
    if (fd >= 0) {
        uint8_t b = 1u;
        ssize_t ignored = write(fd, &b, 1u);
        (void)ignored;
    }
}

static int test_concurrency_and_signal_pipe(const char *base_dir)
{
    pthread_t threads[4];
    tsan_worker_arg_t args[4];
    for (int i = 0; i < 4; ++i) {
        memset(&args[i], 0, sizeof(args[i]));
        snprintf(args[i].base_dir, sizeof(args[i].base_dir), "%s", base_dir);
        args[i].tid_idx = i;
        CHECK(pthread_create(&threads[i], NULL, tsan_stress_worker, &args[i]) == 0);
    }
    for (int i = 0; i < 4; ++i) {
        pthread_join(threads[i], NULL);
        CHECK(args[i].err == 0);
    }

    int pfd[2] = { -1, -1 };
    CHECK(pipe(pfd) == 0);
    g_test_pipe_wr = pfd[1];
    struct sigaction sa, old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = test_sigusr1_handler;
    sigemptyset(&sa.sa_mask);
    CHECK(sigaction(SIGUSR1, &sa, &old_sa) == 0);
    CHECK(raise(SIGUSR1) == 0);

    struct pollfd pf = { pfd[0], POLLIN, 0 };
    CHECK(poll(&pf, 1, 1000) == 1 && (pf.revents & POLLIN) != 0);
    uint8_t code = 0u;
    CHECK(read(pfd[0], &code, 1u) == 1 && code == 1u);

    (void)sigaction(SIGUSR1, &old_sa, NULL);
    g_test_pipe_wr = -1;
    close(pfd[0]);
    close(pfd[1]);
    return 0;
}

static int test_hardened_io_regressions(const char *base_dir)
{
    char hroot[OBS_PATH_MAX];
    char real_d[OBS_PATH_MAX + 32u], sym_d[OBS_PATH_MAX + 32u];
    char kf_real[OBS_PATH_MAX + 64u], kf_sym[OBS_PATH_MAX + 64u];
    char kf_via[OBS_PATH_MAX + 64u], kf_dbl[OBS_PATH_MAX + 64u];
    char kf_dot[OBS_PATH_MAX + 64u], kf_trail[OBS_PATH_MAX + 64u];
    char kf_fifo[OBS_PATH_MAX + 64u];
    char x_anc[OBS_PATH_MAX + 32u], x_sub[OBS_PATH_MAX + 64u], x_kf[OBS_PATH_MAX + 96u];
    char sys_leaf_sym[OBS_PATH_MAX + 64u], sys_fifo[OBS_PATH_MAX + 64u];
    char sys_par_sym[OBS_PATH_MAX + 64u];
    struct stat sym_st;
    char buf[64];
    obs_keyset_t ks;
    obs_io_stats_t io;
    const char *sample_key =
        "fg_key.0 = 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n";

    memset(&io, 0, sizeof(io));
    CHECK(snprintf(hroot, sizeof(hroot), "%s/harden_io", base_dir) < (int)sizeof(hroot));
    CHECK(mkdir_p(hroot) == 0);
    CHECK(snprintf(real_d, sizeof(real_d), "%s/real", hroot) < (int)sizeof(real_d));
    CHECK(snprintf(sym_d, sizeof(sym_d), "%s/sym", hroot) < (int)sizeof(sym_d));
    CHECK(snprintf(kf_real, sizeof(kf_real), "%s/k.conf", real_d) < (int)sizeof(kf_real));
    CHECK(snprintf(kf_sym, sizeof(kf_sym), "%s/k_sym.conf", real_d) < (int)sizeof(kf_sym));
    CHECK(snprintf(kf_via, sizeof(kf_via), "%s/k.conf", sym_d) < (int)sizeof(kf_via));
    CHECK(snprintf(kf_dbl, sizeof(kf_dbl), "%s//k.conf", sym_d) < (int)sizeof(kf_dbl));
    CHECK(snprintf(kf_dot, sizeof(kf_dot), "%s/./k.conf", sym_d) < (int)sizeof(kf_dot));
    CHECK(snprintf(kf_trail, sizeof(kf_trail), "%s/", kf_real) < (int)sizeof(kf_trail));
    CHECK(snprintf(kf_fifo, sizeof(kf_fifo), "%s/k.fifo", real_d) < (int)sizeof(kf_fifo));

    CHECK(mkdir_p(real_d) == 0);
    (void)unlink(sym_d);
    (void)unlink(kf_sym);
    (void)unlink(kf_fifo);
    CHECK(write_file_create(hroot, "/real/k.conf", sample_key) == 0);
    CHECK(symlink("real", sym_d) == 0);
    CHECK(symlink("k.conf", kf_sym) == 0);
    CHECK(mkfifo(kf_fifo, 0600) == 0);

    /* Keyfile loader: valid file OK; leaf/parent symlinks, sym//, sym/./, trailing /, FIFO rejected */
    CHECK(obs_keyset_load_file(kf_real, &ks) == 0 && ks.fg_key_count == 1u);
    obs_keyset_zero(&ks);
    CHECK(obs_keyset_load_file(kf_sym, &ks) == -ELOOP);
    CHECK(obs_keyset_load_file(kf_via, &ks) == -ELOOP);
    CHECK(obs_keyset_load_file(kf_dbl, &ks) == -ELOOP);
    CHECK(obs_keyset_load_file(kf_dot, &ks) == -ELOOP);
    CHECK(obs_keyset_load_file(kf_trail, &ks) == -EISDIR);
    CHECK(obs_keyset_load_file(real_d, &ks) == -EISDIR);
    CHECK(obs_keyset_load_file(kf_fifo, &ks) == -EINVAL);

    /* Execute-only (0111, simulating non-owner 0711/0771) ancestor dir MUST succeed via O_PATH */
    CHECK(snprintf(x_anc, sizeof(x_anc), "%s/xanc", hroot) < (int)sizeof(x_anc));
    CHECK(snprintf(x_sub, sizeof(x_sub), "%s/sub", x_anc) < (int)sizeof(x_sub));
    CHECK(snprintf(x_kf, sizeof(x_kf), "%s/k.conf", x_sub) < (int)sizeof(x_kf));
    (void)chmod(x_anc, 0755);
    CHECK(mkdir_p(x_sub) == 0);
    CHECK(write_file_create(hroot, "/xanc/sub/k.conf", sample_key) == 0);
    CHECK(chmod(x_anc, 0111) == 0);
    CHECK(obs_keyset_load_file(x_kf, &ks) == 0 && ks.fg_key_count == 1u);
    obs_keyset_zero(&ks);
    CHECK(chmod(x_anc, 0755) == 0);

    /* Sysfs helpers: reject leaf symlink & FIFO (no hang!), allow symlinked parent dir (/sys/class/...) */
    CHECK(write_file_create(hroot, "/sys/devices/bat/val", "42\n") == 0);
    CHECK(snprintf(sys_par_sym, sizeof(sys_par_sym), "%s/sys/class_bat", hroot) < (int)sizeof(sys_par_sym));
    (void)unlink(sys_par_sym);
    CHECK(symlink("devices/bat", sys_par_sym) == 0);
    CHECK(lstat(sys_par_sym, &sym_st) == 0 && S_ISLNK(sym_st.st_mode));
    CHECK(obs_sysfs_read_str(hroot, "/sys/class_bat/val", buf, sizeof(buf), &io) == 0 && strcmp(buf, "42") == 0);
    CHECK(obs_sysfs_write_str(hroot, "/sys/class_bat/val", "7\n", &io) == 0);
    CHECK(obs_sysfs_read_str(hroot, "/sys/class_bat/val", buf, sizeof(buf), &io) == 0 && strcmp(buf, "7") == 0);

    CHECK(snprintf(sys_leaf_sym, sizeof(sys_leaf_sym), "%s/sys/devices/bat/sym_leaf", hroot) < (int)sizeof(sys_leaf_sym));
    CHECK(snprintf(sys_fifo, sizeof(sys_fifo), "%s/sys/devices/bat/trap.fifo", hroot) < (int)sizeof(sys_fifo));
    (void)unlink(sys_leaf_sym);
    (void)unlink(sys_fifo);
    CHECK(symlink("val", sys_leaf_sym) == 0);
    CHECK(mkfifo(sys_fifo, 0600) == 0);
    CHECK(obs_sysfs_read_str(hroot, "/sys/devices/bat/sym_leaf", buf, sizeof(buf), &io) == -ELOOP);
    CHECK(obs_sysfs_write_str(hroot, "/sys/devices/bat/sym_leaf", "9\n", &io) == -ELOOP);
    CHECK(obs_sysfs_read_str(hroot, "/sys/devices/bat/trap.fifo", buf, sizeof(buf), &io) == -EINVAL);
    CHECK(obs_sysfs_write_str(hroot, "/sys/devices/bat/trap.fifo", "9\n", &io) == -ENXIO);
    CHECK(obs_sysfs_read_str(hroot, "/sys/devices/bat", buf, sizeof(buf), &io) == -EISDIR);
    return 0;
}

static void capture_sleep_ms_cb(uint32_t ms, void *user)
{
    uint32_t *out_max = (uint32_t *)user;
    if (out_max && ms > *out_max) {
        *out_max = ms;
    }
}

static int test_crypto_wipe_and_poll_sat(const char *hroot)
{
    uint8_t dec[8];
    memset(dec, 0xCC, sizeof(dec));
    CHECK(obs_hex_decode("deadbeef0102ZZ04", dec, sizeof(dec)) == -EINVAL);
    {
        uint8_t acc = 0u;
        for (size_t i = 0u; i < sizeof(dec); ++i) {
            acc |= dec[i];
        }
        CHECK(acc == 0u);
    }

    /* Verify vdm_poll_interval_ms = 0x80000000u saturates *2 to UINT32_MAX (never wraps to 0) */
    CHECK(write_file_create(hroot, OBS_PATH_FG_AUTHENTIC, "1\n") == 0);
    CHECK(write_file_create(hroot, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(hroot, OBS_PATH_USB_ONLINE, "1\n") == 0);
    CHECK(write_file_create(hroot, OBS_PATH_SUBPMIC_REAL_TYPE, "USB_PD\n") == 0);
    CHECK(write_file_create(hroot, OBS_PATH_PD_SVID, "0x2717\n") == 0);
    CHECK(write_file_create(hroot, OBS_PATH_PD_IS_ADAPTER, "1\n") == 0);
    CHECK(write_file_create(hroot, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
    CHECK(write_file_create(hroot, OBS_PATH_PD_VERIFIED, "0\n") == 0);
    CHECK(write_file_create(hroot, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
    CHECK(write_file_create(hroot, OBS_PATH_PD_VDM_CMD, "0,null\n") == 0);
    {
        obs_config_t scfg;
        obs_keyset_t sks;
        obs_engine_t seng;
        uint32_t max_sleep = 0u;
        obs_config_init_defaults(&scfg);
        scfg.sysroot = hroot;
        scfg.enable_mi_dr_swap = false;
        scfg.enable_generic_pps = false;
        scfg.vdm_poll_interval_ms = 0x80000000u;
        scfg.sleep_ms_fn = capture_sleep_ms_cb;
        scfg.sleep_user = &max_sleep;
        obs_keyset_zero(&sks);
        obs_engine_init(&seng, &scfg, &sks);
        (void)obs_engine_on_event(&seng);
        obs_engine_destroy(&seng);
        CHECK(max_sleep == UINT32_MAX);
    }
    return 0;
}

static int test_usb_type_fallback_and_soc_guard(const char *base_dir)
{
    char troot[320];
    CHECK(snprintf(troot, sizeof(troot), "%s/usb_type_fb", base_dir) < (int)sizeof(troot));

    /* 1. Pure parser matrix: strict exact-token matching */
    CHECK(obs_parse_usb_type("USB_PD") == OBS_USB_TYPE_USB_PD);
    CHECK(obs_parse_usb_type("PD") == OBS_USB_TYPE_USB_PD);
    CHECK(obs_parse_usb_type("USB_PD_PPS") == OBS_USB_TYPE_USB_PD_PPS);
    CHECK(obs_parse_usb_type("PD_PPS") == OBS_USB_TYPE_USB_PD_PPS);
    CHECK(obs_parse_usb_type("USB_HVDCP") == OBS_USB_TYPE_USB_HVDCP);
    CHECK(obs_parse_usb_type("USB_HVDCP_3") == OBS_USB_TYPE_USB_HVDCP);
    CHECK(obs_parse_usb_type("USB_HVDCP_3P5") == OBS_USB_TYPE_USB_HVDCP);
    CHECK(obs_parse_usb_type("USB_DCP") == OBS_USB_TYPE_USB_DCP);
    CHECK(obs_parse_usb_type("DCP") == OBS_USB_TYPE_USB_DCP);
    CHECK(obs_parse_usb_type("USB_CDP") == OBS_USB_TYPE_USB_CDP);
    CHECK(obs_parse_usb_type("USB") == OBS_USB_TYPE_USB);
    CHECK(obs_parse_usb_type("SDP") == OBS_USB_TYPE_USB);
    CHECK(obs_parse_usb_type("Unknown") == OBS_USB_TYPE_UNKNOWN);
    CHECK(obs_parse_usb_type("") == OBS_USB_TYPE_UNKNOWN);
    CHECK(obs_parse_usb_type(NULL) == OBS_USB_TYPE_UNKNOWN);
    CHECK(obs_parse_usb_type("USB_PD_FAKE") == OBS_USB_TYPE_UNKNOWN);
    CHECK(obs_parse_usb_type("USB_PD_PPS_EXT") == OBS_USB_TYPE_UNKNOWN);
    CHECK(strcmp(obs_usb_type_name(OBS_USB_TYPE_USB_PD), "USB_PD") == 0);
    CHECK(strcmp(obs_usb_type_name(OBS_USB_TYPE_USB_PD_PPS), "USB_PD_PPS") == 0);
    CHECK(strcmp(obs_usb_type_name(OBS_USB_TYPE_USB_HVDCP), "USB_HVDCP") == 0);
    CHECK(strcmp(obs_usb_type_name(OBS_USB_TYPE_USB_DCP), "USB_DCP") == 0);
    CHECK(strcmp(obs_usb_type_name(OBS_USB_TYPE_USB), "USB") == 0);

    /* Minimal XRING O1 6.18.32 mock sysfs: NO subpmic-battery/real_type, NO usb/real_type */
    CHECK(write_file_create(troot, OBS_PATH_FG_AUTHENTIC, "1\n") == 0);
    CHECK(write_file_create(troot, OBS_PATH_USB_ONLINE, "1\n") == 0);
    CHECK(write_file_create(troot, OBS_PATH_WLS_ONLINE, "0\n") == 0);
    CHECK(write_file_create(troot, OBS_PATH_PD_SVID, "0000\n") == 0);
    CHECK(write_file_create(troot, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
    CHECK(write_file_create(troot, OBS_PATH_PD_VERIFIED, "0\n") == 0);
    CHECK(write_file_create(troot, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
    CHECK(write_file_create(troot, OBS_PATH_TCPC_CAPS_INFO,
                            "remote_src_cap(type, vmin, vmax, ioper):\n"
                            "0 5000 5000 3000\n") == 0);

    /* Ensure usb/real_type and subpmic/real_type are absent (ENOENT) */
    {
        char p_rt[OBS_PATH_MAX], p_sub[OBS_PATH_MAX];
        CHECK(obs_join_sysroot(p_rt, sizeof(p_rt), troot, OBS_PATH_USB_REAL_TYPE) == 0);
        CHECK(obs_join_sysroot(p_sub, sizeof(p_sub), troot, OBS_PATH_SUBPMIC_REAL_TYPE) == 0);
        (void)unlink(p_rt);
        (void)unlink(p_sub);
    }

    obs_usb_type_t ut = OBS_USB_TYPE_UNKNOWN;
    obs_usb_type_src_t usrc = OBS_USB_TYPE_SRC_NONE;
    obs_io_stats_t io;
    memset(&io, 0, sizeof(io));

    /* 2. Fallback to usb/type when usb/real_type returns ENOENT: USB_PD */
    CHECK(write_file_create(troot, OBS_PATH_USB_TYPE, "USB_PD\n") == 0);
    CHECK(obs_sysfs_read_usb_type(troot, &ut, &usrc, &io) == 0);
    CHECK(ut == OBS_USB_TYPE_USB_PD && usrc == OBS_USB_TYPE_SRC_USB_TYPE);

    {
        obs_config_t cfg;
        obs_keyset_t ks;
        obs_engine_t eng;
        obs_config_init_defaults(&cfg);
        cfg.sysroot = troot;
        obs_keyset_zero(&ks);
        obs_engine_init(&eng, &cfg, &ks);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.last_usb_type == OBS_USB_TYPE_USB_PD);
        CHECK(eng.st.last_usb_type_src == OBS_USB_TYPE_SRC_USB_TYPE);
        CHECK(eng.st.last_action == OBS_ACT_FIXED_PD_UNBLOCK);
        obs_engine_destroy(&eng);
    }

    /* 3. Fallback to usb/type: non-PD standard types (USB_HVDCP / USB_DCP / USB) never unlock PD */
    {
        const char *non_pd_vals[3] = { "USB_HVDCP\n", "USB_DCP\n", "USB\n" };
        const obs_usb_type_t non_pd_exp[3] = {
            OBS_USB_TYPE_USB_HVDCP, OBS_USB_TYPE_USB_DCP, OBS_USB_TYPE_USB
        };
        for (size_t k = 0u; k < 3u; ++k) {
            CHECK(write_file_create(troot, OBS_PATH_USB_TYPE, non_pd_vals[k]) == 0);
            CHECK(write_file_create(troot, OBS_PATH_PD_VERIFIED, "0\n") == 0);
            CHECK(obs_sysfs_read_usb_type(troot, &ut, &usrc, &io) == 0);
            CHECK(ut == non_pd_exp[k] && usrc == OBS_USB_TYPE_SRC_USB_TYPE);

            obs_config_t cfg;
            obs_keyset_t ks;
            obs_engine_t eng;
            obs_config_init_defaults(&cfg);
            cfg.sysroot = troot;
            obs_keyset_zero(&ks);
            obs_engine_init(&eng, &cfg, &ks);
            CHECK(obs_engine_on_event(&eng) == 0);
            CHECK(eng.st.last_action == OBS_ACT_NONE);
            int64_t ver = -1;
            CHECK(obs_sysfs_read_i64(troot, OBS_PATH_PD_VERIFIED, &ver, NULL) == 0 && ver == 0);
            obs_engine_destroy(&eng);
        }
    }

    /* 4. Fallback to usb/type: USB_PD_PPS with 65W 3.25A APDO MUST enforce -800mA OCP guardrail */
    CHECK(write_file_create(troot, OBS_PATH_USB_TYPE, "USB_PD_PPS\n") == 0);
    CHECK(write_file_create(troot, OBS_PATH_PD_VERIFIED, "0\n") == 0);
    CHECK(write_file_create(troot, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
    CHECK(write_file_create(troot, OBS_PATH_TCPC_CAPS_INFO,
                            "remote_src_cap(type, vmin, vmax, ioper):\n"
                            "0 5000 5000 3000\n"
                            "3 3300 20000 3250\n") == 0);
    {
        obs_config_t cfg;
        obs_keyset_t ks;
        obs_engine_t eng;
        obs_config_init_defaults(&cfg);
        cfg.sysroot = troot;
        cfg.max_unlock_soc_pct = 70u;
        obs_keyset_zero(&ks);
        obs_engine_init(&eng, &cfg, &ks);

        /* 4a. >70% SOC guardrail: capacity=71 & capacity=100 & missing/invalid MUST block all writes */
        CHECK(write_file_create(troot, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.last_action == OBS_ACT_SOC_GUARD_BLOCK);
        CHECK(eng.st.soc_guard_blocked_count == 1u);
        int64_t ver = -1, curr = -1;
        CHECK(obs_sysfs_read_i64(troot, OBS_PATH_PD_VERIFIED, &ver, NULL) == 0 && ver == 0);
        CHECK(obs_sysfs_read_i64(troot, OBS_PATH_THERMAL_WIRED_UA, &curr, NULL) == 0 && curr == 0);

        CHECK(write_file_create(troot, OBS_PATH_BATT_CAPACITY, "100\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.last_action == OBS_ACT_SOC_GUARD_BLOCK);
        CHECK(eng.st.soc_guard_blocked_count == 2u);
        CHECK(obs_sysfs_read_i64(troot, OBS_PATH_PD_VERIFIED, &ver, NULL) == 0 && ver == 0);

        CHECK(write_file_create(troot, OBS_PATH_BATT_CAPACITY, "150\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.last_action == OBS_ACT_SOC_GUARD_BLOCK);
        CHECK(eng.st.soc_guard_blocked_count == 3u);

        /* 4b. <=70% SOC (65%): unlocks with mandatory -800mA OCP guardrail (3250*4 - 800 = 12200mA) */
        CHECK(write_file_create(troot, OBS_PATH_BATT_CAPACITY, "65\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        CHECK(obs_sysfs_read_i64(troot, OBS_PATH_THERMAL_WIRED_UA, &curr, NULL) == 0 && curr == 12200000);
        CHECK(obs_sysfs_read_i64(troot, OBS_PATH_PD_VERIFIED, &ver, NULL) == 0 && ver == 1);

        /*
         * 4c. PoC-B1 regression: active 65W DIV_4 crosses SOC 65 -> 71 -> 69 with --max-soc 70.
         * MUST NEVER release the active -800mA OCP guard, MUST still re-enforce if kernel
         * raises wired_chg_curr above 12200000 at SOC=71, and MUST stay enforced at SOC=69.
         */
        CHECK(write_file_create(troot, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
        CHECK(obs_sysfs_read_i64(troot, OBS_PATH_THERMAL_WIRED_UA, &curr, NULL) == 0 && curr == 12200000);

        CHECK(write_file_create(troot, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        CHECK(obs_sysfs_read_i64(troot, OBS_PATH_THERMAL_WIRED_UA, &curr, NULL) == 0 && curr == 12200000);

        CHECK(write_file_create(troot, OBS_PATH_BATT_CAPACITY, "69\n") == 0);
        CHECK(write_file_create(troot, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(obs_sysfs_read_i64(troot, OBS_PATH_THERMAL_WIRED_UA, &curr, NULL) == 0 && curr == 12200000);
        obs_engine_destroy(&eng);
    }

    /*
     * 4d. PoC-B2 regression: daemon restarts with verified=1, wired_chg_curr=0, SOC=71, --max-soc 70.
     * Restart-resilience path MUST still re-apply 12200000 uA OCP guard instead of early-returning!
     */
    {
        CHECK(write_file_create(troot, OBS_PATH_PD_VERIFIED, "1\n") == 0);
        CHECK(write_file_create(troot, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(write_file_create(troot, OBS_PATH_BATT_CAPACITY, "71\n") == 0);

        obs_config_t cfg;
        obs_keyset_t ks;
        obs_engine_t eng;
        obs_config_init_defaults(&cfg);
        cfg.sysroot = troot;
        cfg.max_unlock_soc_pct = 70u;
        obs_keyset_zero(&ks);
        obs_engine_init(&eng, &cfg, &ks);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        int64_t curr = -1;
        CHECK(obs_sysfs_read_i64(troot, OBS_PATH_THERMAL_WIRED_UA, &curr, NULL) == 0 && curr == 12200000);
        obs_engine_destroy(&eng);
    }

    /*
     * 4e. PoC-B3 regression: FIXED_PD_UNBLOCK at SOC=65 -> transient SOC=71 (USB_PD and USB_PD_PPS)
     * MUST NOT overwrite last_action=FIXED_PD_UNBLOCK -> SOC drops to 65 with USB_PD_PPS + 65W APDO
     * MUST cleanly upgrade to PPS_DIV4_OCP_GUARD (12200000 uA + verified=1)!
     */
    {
        CHECK(write_file_create(troot, OBS_PATH_USB_TYPE, "USB_PD\n") == 0);
        CHECK(write_file_create(troot, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(troot, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(write_file_create(troot, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "0 5000 5000 3000\n") == 0);
        CHECK(write_file_create(troot, OBS_PATH_BATT_CAPACITY, "65\n") == 0);

        obs_config_t cfg;
        obs_keyset_t ks;
        obs_engine_t eng;
        obs_config_init_defaults(&cfg);
        cfg.sysroot = troot;
        cfg.max_unlock_soc_pct = 70u;
        obs_keyset_zero(&ks);
        obs_engine_init(&eng, &cfg, &ks);

        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.session_handled);
        CHECK(eng.st.last_action == OBS_ACT_FIXED_PD_UNBLOCK);

        /* Transient SOC=71 while still USB_PD, then with USB_PD_PPS -> blocked, last_action preserved */
        CHECK(write_file_create(troot, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.last_action == OBS_ACT_FIXED_PD_UNBLOCK);

        CHECK(write_file_create(troot, OBS_PATH_USB_TYPE, "USB_PD_PPS\n") == 0);
        CHECK(write_file_create(troot, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "0 5000 5000 3000\n"
                                "3 3300 20000 3250\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.last_action == OBS_ACT_FIXED_PD_UNBLOCK);
        CHECK(eng.st.soc_guard_blocked_count == 1u);
        int64_t ver = -1, curr = -1;
        CHECK(obs_sysfs_read_i64(troot, OBS_PATH_PD_VERIFIED, &ver, NULL) == 0 && ver == 0);

        /* SOC drops back to 65 -> late upgrade succeeds cleanly! */
        CHECK(write_file_create(troot, OBS_PATH_BATT_CAPACITY, "65\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
        CHECK(eng.st.ocp_guard_active);
        CHECK(obs_sysfs_read_i64(troot, OBS_PATH_THERMAL_WIRED_UA, &curr, NULL) == 0 && curr == 12200000);
        CHECK(obs_sysfs_read_i64(troot, OBS_PATH_PD_VERIFIED, &ver, NULL) == 0 && ver == 1);
        obs_engine_destroy(&eng);
    }

    /*
     * 4f. PoC-B4 regression: strict ENOENT-only fallback on Priority 2 (subpmic-battery/real_type).
     * When subpmic-battery/real_type exists and reports "NONSTD" or "Unknown", MUST return
     * OBS_USB_TYPE_UNKNOWN directly from SUBPMIC_REAL_TYPE without consulting usb/type (even if
     * usb/type is USB_PD_PPS or chmod 000)!
     */
    {
        char p_sub[OBS_PATH_MAX], p_ut[OBS_PATH_MAX];
        CHECK(obs_join_sysroot(p_sub, sizeof(p_sub), troot, OBS_PATH_SUBPMIC_REAL_TYPE) == 0);
        CHECK(obs_join_sysroot(p_ut, sizeof(p_ut), troot, OBS_PATH_USB_TYPE) == 0);
        CHECK(write_file_create(troot, OBS_PATH_USB_TYPE, "USB_PD_PPS\n") == 0);
        CHECK(write_file_create(troot, OBS_PATH_SUBPMIC_REAL_TYPE, "NONSTD\n") == 0);
        CHECK(obs_sysfs_read_usb_type(troot, &ut, &usrc, &io) == 0);
        CHECK(ut == OBS_USB_TYPE_UNKNOWN && usrc == OBS_USB_TYPE_SRC_SUBPMIC_REAL_TYPE);

        if (geteuid() != 0) {
            CHECK(write_file_create(troot, OBS_PATH_SUBPMIC_REAL_TYPE, "Unknown\n") == 0);
            CHECK(chmod(p_ut, 0000) == 0);
            int rc_sub = obs_sysfs_read_usb_type(troot, &ut, &usrc, &io);
            (void)chmod(p_ut, 0644);
            CHECK(rc_sub == 0);
            CHECK(ut == OBS_USB_TYPE_UNKNOWN && usrc == OBS_USB_TYPE_SRC_SUBPMIC_REAL_TYPE);
        }
        CHECK(unlink(p_sub) == 0);
    }

    /* 5. Priority test: usb/real_type takes precedence over usb/type when present */
    CHECK(write_file_create(troot, OBS_PATH_USB_TYPE, "USB_DCP\n") == 0);
    CHECK(write_file_create(troot, OBS_PATH_USB_REAL_TYPE, "USB_PD_PPS\n") == 0);
    CHECK(obs_sysfs_read_usb_type(troot, &ut, &usrc, &io) == 0);
    CHECK(ut == OBS_USB_TYPE_USB_PD_PPS && usrc == OBS_USB_TYPE_SRC_USB_REAL_TYPE);

    /* 6. Negative: malicious oversize string in usb/real_type MUST fail closed (-E2BIG, no fallback!) */
    {
        char big[160];
        memset(big, 'A', sizeof(big) - 1u);
        memcpy(big, "USB_PD ", 7u);
        big[sizeof(big) - 1u] = '\0';
        CHECK(write_file_create(troot, OBS_PATH_USB_TYPE, "USB_PD\n") == 0);
        CHECK(write_file_create(troot, OBS_PATH_USB_REAL_TYPE, big) == 0);
        CHECK(obs_sysfs_read_usb_type(troot, &ut, &usrc, &io) == -E2BIG);
        CHECK(ut == OBS_USB_TYPE_UNKNOWN && usrc == OBS_USB_TYPE_SRC_NONE);

        /* Also verify oversize string directly in usb/type when usb/real_type is ENOENT */
        char p_rt[OBS_PATH_MAX];
        CHECK(obs_join_sysroot(p_rt, sizeof(p_rt), troot, OBS_PATH_USB_REAL_TYPE) == 0);
        CHECK(unlink(p_rt) == 0);
        CHECK(write_file_create(troot, OBS_PATH_USB_TYPE, big) == 0);
        CHECK(obs_sysfs_read_usb_type(troot, &ut, &usrc, &io) == -E2BIG);
        CHECK(ut == OBS_USB_TYPE_UNKNOWN);
    }

    /* 7. Negative: permission error (chmod 000) on usb/real_type MUST fail closed (-EACCES, no fallback!) */
    if (geteuid() != 0) {
        char p_rt[OBS_PATH_MAX];
        CHECK(obs_join_sysroot(p_rt, sizeof(p_rt), troot, OBS_PATH_USB_REAL_TYPE) == 0);
        CHECK(write_file_create(troot, OBS_PATH_USB_TYPE, "USB_PD\n") == 0);
        CHECK(write_file_create(troot, OBS_PATH_USB_REAL_TYPE, "USB_PD\n") == 0);
        CHECK(chmod(p_rt, 0000) == 0);
        int prc = obs_sysfs_read_usb_type(troot, &ut, &usrc, &io);
        (void)chmod(p_rt, 0644);
        CHECK(prc == -EACCES);
        CHECK(ut == OBS_USB_TYPE_UNKNOWN && usrc == OBS_USB_TYPE_SRC_NONE);

        /* Verify engine does NOT unlock PD when usb/real_type returns EACCES */
        CHECK(write_file_create(troot, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(chmod(p_rt, 0000) == 0);
        {
            obs_config_t cfg;
            obs_keyset_t ks;
            obs_engine_t eng;
            obs_config_init_defaults(&cfg);
            cfg.sysroot = troot;
            obs_keyset_zero(&ks);
            obs_engine_init(&eng, &cfg, &ks);
            CHECK(obs_engine_on_event(&eng) == 0);
            CHECK(eng.st.last_action == OBS_ACT_NONE);
            CHECK(eng.st.last_usb_type == OBS_USB_TYPE_UNKNOWN);
            int64_t ver = -1;
            CHECK(obs_sysfs_read_i64(troot, OBS_PATH_PD_VERIFIED, &ver, NULL) == 0 && ver == 0);
            obs_engine_destroy(&eng);
        }
        CHECK(chmod(p_rt, 0644) == 0);
        CHECK(unlink(p_rt) == 0);
    }

    /* 8. Negative: symlink leaf on usb/type rejected with -ELOOP */
    {
        char p_ut[OBS_PATH_MAX];
        CHECK(obs_join_sysroot(p_ut, sizeof(p_ut), troot, OBS_PATH_USB_TYPE) == 0);
        (void)unlink(p_ut);
        CHECK(symlink("online", p_ut) == 0);
        CHECK(obs_sysfs_read_usb_type(troot, &ut, &usrc, &io) == -ELOOP);
        CHECK(ut == OBS_USB_TYPE_UNKNOWN);
        CHECK(unlink(p_ut) == 0);
    }

    return 0;
}

int main(int argc, char **argv)
{
    const char *base_dir = (argc > 1 && argv[1][0] != '\0') ? argv[1] : ".build_tmp/ut_fs";
    if (mkdir_p(base_dir) != 0) {
        fprintf(stderr, "Failed creating test work dir: %s\n", base_dir);
        return 1;
    }

    if (test_crypto_rfc_vectors() != 0) {
        return 1;
    }
    if (test_sysfs_and_parsers(base_dir) != 0) {
        return 1;
    }
    if (test_engine_state_machines(base_dir) != 0) {
        return 1;
    }
    if (test_concurrency_and_signal_pipe(base_dir) != 0) {
        return 1;
    }
    if (test_hardened_io_regressions(base_dir) != 0) {
        return 1;
    }
    {
        char sat_root[320];
        CHECK(snprintf(sat_root, sizeof(sat_root), "%s/harden_sat", base_dir) < (int)sizeof(sat_root));
        if (test_crypto_wipe_and_poll_sat(sat_root) != 0) {
            return 1;
        }
    }
    if (test_usb_type_fallback_and_soc_guard(base_dir) != 0) {
        return 1;
    }

    printf("OBS_UNIT_SUITE_PASS checks=%d\n", g_checks_passed);
    return 0;
}
