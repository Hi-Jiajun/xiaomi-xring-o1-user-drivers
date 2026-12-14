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
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static int g_checks_passed = 0;
static int g_perm_tests_executed = 0;
static int g_perm_tests_skipped = 0;

#define PERM_TEST_RECORD(name)                                                           \
    do {                                                                                 \
        g_perm_tests_executed++;                                                         \
        printf("[PERM_TEST] %02d %-56s EXECUTED (uid=%u euid=%u)\n",                     \
               g_perm_tests_executed, (name), (unsigned)getuid(), (unsigned)geteuid());  \
    } while (0)

#define PERM_TEST_SKIP(name)                                                             \
    do {                                                                                 \
        g_perm_tests_skipped++;                                                          \
        printf("[PERM_TEST] -- %-56s SKIPPED  (uid=%u euid=%u)\n",                       \
               (name), (unsigned)getuid(), (unsigned)geteuid());                         \
    } while (0)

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
    if (geteuid() != 0) {
        PERM_TEST_RECORD("sysfs_ro_node_0444_write_eacces");
        char ro_path[OBS_PATH_MAX];
        CHECK(write_file_create(root, "/sys/ro_node", "0\n") == 0);
        CHECK(obs_join_sysroot(ro_path, sizeof(ro_path), root, "/sys/ro_node") == 0);
        CHECK(chmod(ro_path, 0444) == 0);
        CHECK(obs_sysfs_write_str(root, "/sys/ro_node", "1\n", &io) == -EACCES);
        CHECK(chmod(ro_path, 0644) == 0);
    } else {
        PERM_TEST_SKIP("sysfs_ro_node_0444_write_eacces");
    }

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
    CHECK(!caps.has_caps_info);

    /* Header-only, empty-section, and truncated/malformed caps_info MUST fail closed */
    CHECK(obs_parse_tcpc_caps_info("remote_src_cap(type, vmin, vmax, ioper):\n", &caps) == -ENODATA);
    CHECK(!caps.has_caps_info);
    CHECK(obs_parse_tcpc_caps_info(
        "remote_src_cap(type, vmin, vmax, ioper):\n\n"
        "remote_snk_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n", &caps) == -ENODATA);
    CHECK(!caps.has_caps_info);
    CHECK(obs_parse_tcpc_caps_info(
        "remote_src_cap(type, vmin, vmax, ioper):\n3 3300 21000\n", &caps) == -EBADMSG);
    CHECK(!caps.has_caps_info);
    CHECK(obs_parse_tcpc_caps_info(
        "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 210", &caps) == -EBADMSG);
    CHECK(!caps.has_caps_info);
    CHECK(obs_parse_tcpc_caps_info(
        "remote_src_cap(type, vmin, vmax, ioper):\n9 3300 21000 3250\n", &caps) == -EBADMSG);
    CHECK(!caps.has_caps_info);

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
    bool timeout_cmd6;
    bool chmod_vp_ro_on_cmd6;
    bool reject_cmd8;
    uint32_t delay_snk_ready_ticks;
    bool saw_cmd7;
    bool saw_cmd6;
    bool saw_cmd8;
    bool saw_vp_one_before_cmd6;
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
                if (ctx->chmod_vp_ro_on_cmd6) {
                    int64_t vp_now = -1;
                    if (obs_sysfs_read_i64(ctx->root, OBS_PATH_PD_VERIFY_PROC, &vp_now, NULL) == 0 &&
                        vp_now == 1) {
                        ctx->saw_vp_one_before_cmd6 = true;
                    }
                    char vp_path[OBS_PATH_MAX];
                    if (obs_join_sysroot(vp_path, sizeof(vp_path), ctx->root, OBS_PATH_PD_VERIFY_PROC) == 0) {
                        (void)chmod(vp_path, 0444);
                    }
                }
                if (ctx->timeout_cmd6) {
                    snprintf(last_vdm, sizeof(last_vdm), "6,01000000");
                } else if (ctx->nak_cmd6) {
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
    if (geteuid() != 0) {
        PERM_TEST_RECORD("engine_4f_65w_thermal_0444_failsafe_div2");
        CHECK(chmod(therm_path, 0444) == 0);
        CHECK(obs_engine_on_event(&eng) == -EACCES);
        CHECK(eng.st.last_action == OBS_ACT_PPS_DIV2_UNBLOCK);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        CHECK(chmod(therm_path, 0644) == 0);
    } else {
        PERM_TEST_SKIP("engine_4f_65w_thermal_0444_failsafe_div2");
    }

    /* 4g: 65W OCP rollback if verified write fails -> wired_chg_curr restored to 0 */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "0\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    char ver_path[OBS_PATH_MAX];
    CHECK(obs_join_sysroot(ver_path, sizeof(ver_path), root, OBS_PATH_PD_VERIFIED) == 0);
    if (geteuid() != 0) {
        PERM_TEST_RECORD("engine_4g_verified_0444_rollback_thermal_0");
        CHECK(chmod(ver_path, 0444) == 0);
        CHECK(obs_engine_on_event(&eng) == -EACCES);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
        CHECK(!eng.st.ocp_guard_active);
        CHECK(chmod(ver_path, 0644) == 0);
    } else {
        PERM_TEST_SKIP("engine_4g_verified_0444_rollback_thermal_0");
    }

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
    if (geteuid() != 0) {
        PERM_TEST_RECORD("keyfile_0111_ancestor_opath");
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
    } else {
        PERM_TEST_SKIP("keyfile_0111_ancestor_opath");
    }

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

    /* Verify vdm_poll_interval_ms = 0x80000000u is rejected by hard upper bound (P1-05) */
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
        CHECK(obs_config_validate(&scfg) == -EINVAL);
        CHECK(obs_engine_init(&seng, &scfg, &sks) == -EINVAL);
        CHECK(!seng.st.config_valid);
        obs_engine_destroy(&seng);

        /* Valid upper boundary (OBS_MAX_VDM_POLL_MS) is accepted and bounded <= 2000ms */
        scfg.vdm_poll_interval_ms = OBS_MAX_VDM_POLL_MS;
        CHECK(obs_config_validate(&scfg) == 0);
        CHECK(obs_engine_init(&seng, &scfg, &sks) == 0);
        (void)obs_engine_on_event(&seng);
        obs_engine_destroy(&seng);
        CHECK(max_sleep > 0u && max_sleep <= 2000u);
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
            PERM_TEST_RECORD("usb_type_subpmic_unknown_no_fallback_0000");
            CHECK(write_file_create(troot, OBS_PATH_SUBPMIC_REAL_TYPE, "Unknown\n") == 0);
            CHECK(chmod(p_ut, 0000) == 0);
            int rc_sub = obs_sysfs_read_usb_type(troot, &ut, &usrc, &io);
            (void)chmod(p_ut, 0644);
            CHECK(rc_sub == 0);
            CHECK(ut == OBS_USB_TYPE_UNKNOWN && usrc == OBS_USB_TYPE_SRC_SUBPMIC_REAL_TYPE);
        } else {
            PERM_TEST_SKIP("usb_type_subpmic_unknown_no_fallback_0000");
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
        PERM_TEST_RECORD("usb_real_type_0000_fail_closed");
        char p_rt[OBS_PATH_MAX];
        CHECK(obs_join_sysroot(p_rt, sizeof(p_rt), troot, OBS_PATH_USB_REAL_TYPE) == 0);
        CHECK(write_file_create(troot, OBS_PATH_USB_TYPE, "USB_PD\n") == 0);
        CHECK(write_file_create(troot, OBS_PATH_USB_REAL_TYPE, "USB_PD\n") == 0);
        CHECK(chmod(p_rt, 0000) == 0);
        int prc = obs_sysfs_read_usb_type(troot, &ut, &usrc, &io);
        (void)chmod(p_rt, 0644);
        CHECK(prc == -EACCES);
        CHECK(ut == OBS_USB_TYPE_UNKNOWN && usrc == OBS_USB_TYPE_SRC_NONE);

        /* Verify engine does NOT unlock PD and propagates -EACCES when usb/real_type returns EACCES */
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
            CHECK(obs_engine_on_event(&eng) == -EACCES);
            CHECK(eng.st.retry_needed);
            CHECK(eng.st.last_action == OBS_ACT_NONE);
            CHECK(eng.st.last_usb_type == OBS_USB_TYPE_UNKNOWN);
            int64_t ver = -1;
            CHECK(obs_sysfs_read_i64(troot, OBS_PATH_PD_VERIFIED, &ver, NULL) == 0 && ver == 0);
            obs_engine_destroy(&eng);
        }
        CHECK(chmod(p_rt, 0644) == 0);
        CHECK(unlink(p_rt) == 0);
    } else {
        PERM_TEST_SKIP("usb_real_type_0000_fail_closed");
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

static void count_sleep_calls_cb(uint32_t ms, void *user)
{
    uint32_t *calls = (uint32_t *)user;
    (void)ms;
    if (calls) {
        (*calls)++;
    }
}

typedef struct {
    const char *root;
    const char *watch_rel;
    int64_t     watch_val;
    const char *mutate_rel;
    const char *mutate_content;
    int         mutate_chmod_mode; /* < 0 = no chmod */
    bool        oneshot;
    uint32_t    fired_count;
} test_post_write_fault_t;

static void test_post_write_fault_cb(const char *rel_path, int64_t val, void *user)
{
    test_post_write_fault_t *f = (test_post_write_fault_t *)user;
    if (!f || !rel_path || !f->watch_rel) {
        return;
    }
    if (f->oneshot && f->fired_count > 0u) {
        return;
    }
    if (strcmp(rel_path, f->watch_rel) == 0 && val == f->watch_val) {
        f->fired_count++;
        if (f->mutate_rel && f->mutate_content) {
            (void)write_file_create(f->root, f->mutate_rel, f->mutate_content);
        }
        if (f->mutate_rel && f->mutate_chmod_mode >= 0) {
            char p[OBS_PATH_MAX];
            if (obs_join_sysroot(p, sizeof(p), f->root, f->mutate_rel) == 0) {
                (void)chmod(p, (mode_t)f->mutate_chmod_mode);
            }
        }
    }
}

typedef struct {
    const char *root;
    const char *watch_rel;
    int64_t     watch_val;
    const char *mutate_rel;
    const char *mutate_content;
    int         mutate_chmod_mode; /* < 0 = no chmod */
    bool        oneshot;
    uint32_t    fired_count;
    const char *watch_rel2;
    int64_t     watch_val2;
    const char *mutate_rel2;
    const char *mutate_content2;
    int         mutate_chmod_mode2; /* < 0 = no chmod */
    bool        oneshot2;
    uint32_t    fired_count2;
    uint64_t    total_writes;
    uint64_t    thermal_write_count;
    int64_t     last_thermal_write_val;
    bool        saw_thermal_zero_write;
    bool        saw_verified_nonzero;
    bool        saw_verify_proc_nonzero;
} test_b1r3_audit_hook_t;

static void test_b1r3_audit_hook_cb(const char *rel_path, int64_t val, void *user)
{
    test_b1r3_audit_hook_t *h = (test_b1r3_audit_hook_t *)user;
    if (!h || !rel_path) {
        return;
    }
    h->total_writes++;
    if (strcmp(rel_path, OBS_PATH_THERMAL_WIRED_UA) == 0) {
        h->thermal_write_count++;
        h->last_thermal_write_val = val;
        if (val == 0) {
            h->saw_thermal_zero_write = true;
        }
    } else if (strcmp(rel_path, OBS_PATH_PD_VERIFIED) == 0 && val != 0) {
        h->saw_verified_nonzero = true;
    } else if (strcmp(rel_path, OBS_PATH_PD_VERIFY_PROC) == 0 && val != 0) {
        h->saw_verify_proc_nonzero = true;
    }
    if (h->watch_rel && (!h->oneshot || h->fired_count == 0u) &&
        strcmp(rel_path, h->watch_rel) == 0 && val == h->watch_val) {
        h->fired_count++;
        if (h->mutate_rel && h->mutate_content) {
            (void)write_file_create(h->root, h->mutate_rel, h->mutate_content);
        }
        if (h->mutate_rel && h->mutate_chmod_mode >= 0) {
            char p[OBS_PATH_MAX];
            if (obs_join_sysroot(p, sizeof(p), h->root, h->mutate_rel) == 0) {
                (void)chmod(p, (mode_t)h->mutate_chmod_mode);
            }
        }
    }
    if (h->watch_rel2 && (!h->oneshot2 || h->fired_count2 == 0u) &&
        strcmp(rel_path, h->watch_rel2) == 0 && val == h->watch_val2) {
        h->fired_count2++;
        if (h->mutate_rel2 && h->mutate_content2) {
            (void)write_file_create(h->root, h->mutate_rel2, h->mutate_content2);
        }
        if (h->mutate_rel2 && h->mutate_chmod_mode2 >= 0) {
            char p[OBS_PATH_MAX];
            if (obs_join_sysroot(p, sizeof(p), h->root, h->mutate_rel2) == 0) {
                (void)chmod(p, (mode_t)h->mutate_chmod_mode2);
            }
        }
    }
}

/*
 * ALL-P0-05 regression: transient wired online & USB type read errors must NEVER
 * revoke an active OCP thermal guardrail, and internal guard state must only be
 * cleared after confirmed physical unplug or safe DIV_4 exit PLUS write+readback OK.
 */
static int test_p0_05_transient_read_and_release_guard(const char *base_dir)
{
    char root[OBS_PATH_MAX];
    char p_sub_on[OBS_PATH_MAX], p_usb_on[OBS_PATH_MAX];
    char p_rt[OBS_PATH_MAX], p_therm[OBS_PATH_MAX], p_ver[OBS_PATH_MAX];
    int64_t cur = -1;
    uint32_t sleep_calls = 0u;

    CHECK(snprintf(root, sizeof(root), "%s/p0_05_ocp_hold", base_dir) < (int)sizeof(root));
    CHECK(init_mock_sysfs(root) == 0);
    CHECK(obs_join_sysroot(p_sub_on, sizeof(p_sub_on), root, OBS_PATH_SUBPMIC_ONLINE) == 0);
    CHECK(obs_join_sysroot(p_usb_on, sizeof(p_usb_on), root, OBS_PATH_USB_ONLINE) == 0);
    CHECK(obs_join_sysroot(p_rt, sizeof(p_rt), root, OBS_PATH_SUBPMIC_REAL_TYPE) == 0);
    CHECK(obs_join_sysroot(p_therm, sizeof(p_therm), root, OBS_PATH_THERMAL_WIRED_UA) == 0);
    CHECK(obs_join_sysroot(p_ver, sizeof(p_ver), root, OBS_PATH_PD_VERIFIED) == 0);

    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_USB_ONLINE, "0\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                            "remote_src_cap(type, vmin, vmax, ioper):\n"
                            "3 3300 21000 3250\n") == 0);

    obs_config_t cfg;
    obs_config_init_defaults(&cfg);
    cfg.sysroot = root;
    cfg.sleep_ms_fn = count_sleep_calls_cb;
    cfg.sleep_user = &sleep_calls;

    obs_engine_t eng;
    obs_engine_init(&eng, &cfg, NULL);
    CHECK(obs_engine_startup(&eng) == 0);
    CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
    CHECK(eng.st.ocp_guard_active);
    CHECK(eng.st.ocp_guard_required_ua == 12200000);
    CHECK(eng.st.last_wired_state == OBS_WIRED_ONLINE);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &cur, NULL) == 0 && cur == 12200000);

    /* 1. Primary adapter_online read error while fallback usb/online == 0 -> UNKNOWN, NEVER revoke */
    if (geteuid() != 0) {
        PERM_TEST_RECORD("p0_05_online_and_usb_type_0000_hold_ocp");
        sleep_calls = 0u;
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
        CHECK(chmod(p_sub_on, 0000) == 0);
        int rc = obs_engine_on_event(&eng);
        CHECK(chmod(p_sub_on, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(sleep_calls == 2u); /* 3 total attempts = 2 bounded retry sleeps */
        CHECK(eng.st.last_wired_state == OBS_WIRED_UNKNOWN);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        CHECK(eng.st.session_handled);
        CHECK(eng.st.retry_needed);
        CHECK(eng.st.disconnect_count == 0u);
        CHECK(eng.st.ocp_guard_held_on_err_count == 1u);
        /* Even during online read fault, raised sic_init_fcc is pushed back down to 12200000 */
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &cur, NULL) == 0 && cur == 12200000);

        /* 2. Dual online read error (both adapter_online and usb/online fail) -> UNKNOWN, hold OCP */
        sleep_calls = 0u;
        CHECK(chmod(p_sub_on, 0000) == 0);
        CHECK(chmod(p_usb_on, 0000) == 0);
        rc = obs_engine_on_event(&eng);
        CHECK(chmod(p_sub_on, 0644) == 0);
        CHECK(chmod(p_usb_on, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(sleep_calls == 2u);
        CHECK(eng.st.last_wired_state == OBS_WIRED_UNKNOWN);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        CHECK(eng.st.disconnect_count == 0u);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &cur, NULL) == 0 && cur == 12200000);

        /* 3. USB type read error (-EACCES) while online -> hold active OCP, never write 0 */
        sleep_calls = 0u;
        CHECK(chmod(p_rt, 0000) == 0);
        rc = obs_engine_on_event(&eng);
        CHECK(chmod(p_rt, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(sleep_calls == 2u);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        CHECK(eng.st.session_handled);
        CHECK(eng.st.retry_needed);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &cur, NULL) == 0 && cur == 12200000);
    } else {
        PERM_TEST_SKIP("p0_05_online_and_usb_type_0000_hold_ocp");
    }

    /* 4a. Runtime primary adapter_online sudden -ENOENT while fallback usb/online == 0 -> UNKNOWN! */
    sleep_calls = 0u;
    CHECK(eng.st.subpmic_online_seen);
    CHECK(unlink(p_sub_on) == 0);
    CHECK(obs_engine_on_event(&eng) == -ENOENT);
    CHECK(sleep_calls == 2u);
    CHECK(eng.st.last_wired_state == OBS_WIRED_UNKNOWN);
    CHECK(eng.st.ocp_guard_active);
    CHECK(eng.st.ocp_guard_applied_ua == 12200000);
    CHECK(eng.st.ocp_guard_required_ua == 12200000);
    CHECK(eng.st.session_handled);
    CHECK(eng.st.retry_needed);
    CHECK(eng.st.disconnect_count == 0u);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &cur, NULL) == 0 && cur == 12200000);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);

    /* 4b. Dual online ENOENT (unlinked both nodes) -> UNKNOWN, hold active OCP */
    CHECK(unlink(p_sub_on) == 0);
    CHECK(unlink(p_usb_on) == 0);
    CHECK(obs_engine_on_event(&eng) == -ENOENT);
    CHECK(eng.st.last_wired_state == OBS_WIRED_UNKNOWN);
    CHECK(eng.st.ocp_guard_active);
    CHECK(eng.st.ocp_guard_required_ua == 12200000);
    CHECK(eng.st.disconnect_count == 0u);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &cur, NULL) == 0 && cur == 12200000);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_USB_ONLINE, "0\n") == 0);

    /* 5. Transient Unknown USB type while online -> hold active OCP, never write 0 */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "Unknown\n") == 0);
    CHECK(obs_engine_on_event(&eng) == -EAGAIN);
    CHECK(eng.st.ocp_guard_active);
    CHECK(eng.st.ocp_guard_required_ua == 12200000);
    CHECK(eng.st.session_handled);
    CHECK(eng.st.retry_needed);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &cur, NULL) == 0 && cur == 12200000);

    /* 6. Explicit non-PD type while verified==1 (DIV_4 not exited) -> hold OCP, return -EBUSY */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "DCP\n") == 0);
    CHECK(obs_engine_on_event(&eng) == -EBUSY);
    CHECK(eng.st.ocp_guard_active);
    CHECK(eng.st.ocp_guard_required_ua == 12200000);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &cur, NULL) == 0 && cur == 12200000);

    /* 6b. Explicit non-PD type while verified node is unreadable -> hold OCP, return -EACCES */
    if (geteuid() != 0) {
        PERM_TEST_RECORD("p0_05_non_pd_verified_0000_hold_ocp");
        CHECK(chmod(p_ver, 0000) == 0);
        int vrc = obs_engine_on_event(&eng);
        CHECK(chmod(p_ver, 0644) == 0);
        CHECK(vrc == -EACCES);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &cur, NULL) == 0 && cur == 12200000);
    } else {
        PERM_TEST_SKIP("p0_05_non_pd_verified_0000_hold_ocp");
    }

    /* Restore PD_PPS so we can test unplug restore failure next */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(eng.st.ocp_guard_active);

    /* 7. Physical unplug when restore write fails -> MUST NOT clear ocp_guard_active or session_handled */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "0\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
    if (geteuid() != 0) {
        PERM_TEST_RECORD("p0_05_unplug_restore_0444_0000_keep_guard");
        CHECK(chmod(p_therm, 0444) == 0);
        int rc = obs_engine_on_event(&eng);
        CHECK(chmod(p_therm, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_applied_ua == 12200000);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        CHECK(eng.st.session_handled);
        CHECK(eng.st.retry_needed);
        CHECK(eng.st.ocp_release_fail_count >= 1u);
        CHECK(eng.st.disconnect_count == 0u);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &cur, NULL) == 0 && cur == 12200000);

        /* Also test thermal node unreadable during disconnect -> keep internal guard state */
        CHECK(chmod(p_therm, 0000) == 0);
        rc = obs_engine_on_event(&eng);
        CHECK(chmod(p_therm, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.disconnect_count == 0u);

        /*
         * 7b (Codex baseline.1 Cond 1): Active guard 12200000 raised externally to cur_ua=15600000
         * MUST NOT skip restore write and silently clear guard state!
         * Verify both read-only write failure (-EACCES) and post-write readback mismatch/EACCES.
         */
        PERM_TEST_RECORD("p0_05_raised_15600000_restore_0444_and_readback_fail");
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
        CHECK(chmod(p_therm, 0444) == 0);
        rc = obs_engine_on_event(&eng);
        CHECK(chmod(p_therm, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_applied_ua == 12200000);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        CHECK(eng.st.session_handled);
        CHECK(eng.st.retry_needed);
        CHECK(eng.st.disconnect_count == 0u);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &cur, NULL) == 0 && cur == 15600000);

        /* Post-write readback mismatch: restore writes 0, kernel bounces value back to 15600000 */
        test_post_write_fault_t rb_bounce = {
            .root = root,
            .watch_rel = OBS_PATH_THERMAL_WIRED_UA,
            .watch_val = 0,
            .mutate_rel = OBS_PATH_THERMAL_WIRED_UA,
            .mutate_content = "15600000\n",
            .mutate_chmod_mode = -1,
            .oneshot = true,
            .fired_count = 0u,
        };
        eng.cfg.post_write_hook_fn = test_post_write_fault_cb;
        eng.cfg.post_write_hook_user = &rb_bounce;
        rc = obs_engine_on_event(&eng);
        eng.cfg.post_write_hook_fn = NULL;
        eng.cfg.post_write_hook_user = NULL;
        CHECK(rc == -EIO);
        CHECK(rb_bounce.fired_count == 1u);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_applied_ua == 12200000);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        CHECK(eng.st.session_handled);
        CHECK(eng.st.retry_needed);
        CHECK(eng.st.disconnect_count == 0u);

        /* Post-write readback error: restore writes 0, node flips to write-only (0222) before readback */
        test_post_write_fault_t rb_eacces = {
            .root = root,
            .watch_rel = OBS_PATH_THERMAL_WIRED_UA,
            .watch_val = 0,
            .mutate_rel = OBS_PATH_THERMAL_WIRED_UA,
            .mutate_content = NULL,
            .mutate_chmod_mode = 0222,
            .oneshot = true,
            .fired_count = 0u,
        };
        eng.cfg.post_write_hook_fn = test_post_write_fault_cb;
        eng.cfg.post_write_hook_user = &rb_eacces;
        rc = obs_engine_on_event(&eng);
        CHECK(chmod(p_therm, 0644) == 0);
        eng.cfg.post_write_hook_fn = NULL;
        eng.cfg.post_write_hook_user = NULL;
        CHECK(rc == -EACCES);
        CHECK(rb_eacces.fired_count == 1u);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_applied_ua == 12200000);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        CHECK(eng.st.session_handled);
        CHECK(eng.st.retry_needed);
        CHECK(eng.st.disconnect_count == 0u);
        /* Reset to 15600000 so step 8 verifies clean write+readback from raised value back to 0 */
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
    } else {
        PERM_TEST_SKIP("p0_05_unplug_restore_0444_0000_keep_guard");
        PERM_TEST_SKIP("p0_05_raised_15600000_restore_0444_and_readback_fail");
    }

    /* 8. Once writable again, physical unplug writes 0 + readback verifies 0 -> clears guard cleanly */
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(!eng.st.ocp_guard_active);
    CHECK(eng.st.ocp_guard_applied_ua == 0);
    CHECK(eng.st.ocp_guard_required_ua == 0);
    CHECK(!eng.st.session_handled);
    CHECK(!eng.st.retry_needed);
    CHECK(eng.st.disconnect_count == 1u);
    CHECK(eng.st.last_action == OBS_ACT_DISCONNECTED);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &cur, NULL) == 0 && cur == 0);

    /* 8b. External strictly stricter cap (6000000 < 12200000) is explicitly preserved on disconnect */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(eng.st.ocp_guard_active && eng.st.ocp_guard_applied_ua == 12200000);
    uint64_t prev_kept = eng.st.ocp_stricter_kept_count;
    CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "6000000\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "0\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(!eng.st.ocp_guard_active);
    CHECK(eng.st.ocp_stricter_kept_count == prev_kept + 1u);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &cur, NULL) == 0 && cur == 6000000);
    CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);

    /* 9. Safe DIV_4 exit via explicit DCP with verified==0 releases guard cleanly */
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(eng.st.ocp_guard_active && eng.st.ocp_guard_applied_ua == 12200000);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "DCP\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
    CHECK(obs_engine_on_event(&eng) == 0);
    CHECK(!eng.st.ocp_guard_active);
    CHECK(!eng.st.session_handled);
    CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &cur, NULL) == 0 && cur == 0);

    obs_engine_destroy(&eng);
    return 0;
}

/*
 * ALL-P0-06 regression:
 *  1) Unreadable wired_chg_curr MUST NEVER be treated as 0 (never overwrite/raise stricter cap).
 *  2) Restart resilience with verified==1 when OCP guard or caps_info fails MUST NEVER set
 *     session_handled, must return an error, keep pending recovery, and demote to conservative
 *     state when guard cannot be established.
 *  3) Post-commit immediate readback/re-enforcement MUST run unconditionally after verified=1
 *     even when ocp_guard_active is already true, and post-handled enforcement must not swallow errors.
 */
static int test_p0_06_div4_apply_restart_and_post_commit_verify(const char *base_dir)
{
    char root[OBS_PATH_MAX];
    char p_therm[OBS_PATH_MAX], p_caps[OBS_PATH_MAX], p_ver[OBS_PATH_MAX];
    int64_t v = -1;

    CHECK(snprintf(root, sizeof(root), "%s/p0_06_div4_closure", base_dir) < (int)sizeof(root));
    CHECK(init_mock_sysfs(root) == 0);
    CHECK(obs_join_sysroot(p_therm, sizeof(p_therm), root, OBS_PATH_THERMAL_WIRED_UA) == 0);
    CHECK(obs_join_sysroot(p_caps, sizeof(p_caps), root, OBS_PATH_TCPC_CAPS_INFO) == 0);
    CHECK(obs_join_sysroot(p_ver, sizeof(p_ver), root, OBS_PATH_PD_VERIFIED) == 0);

    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                            "remote_src_cap(type, vmin, vmax, ioper):\n"
                            "3 3300 21000 3250\n") == 0);

    obs_config_t cfg;
    obs_config_init_defaults(&cfg);
    cfg.sysroot = root;
    cfg.sleep_ms_fn = noop_sleep_cb;

    /* 1a. Write-only (0222) wired_chg_curr holding stricter 6000000uA: read failure MUST NOT be treated as 0 */
    if (geteuid() != 0) {
        PERM_TEST_RECORD("p0_06_writeonly_0222_thermal_preserve_6000000");
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "6000000\n") == 0);
        CHECK(chmod(p_therm, 0222) == 0);

        obs_engine_t eng;
        obs_engine_init(&eng, &cfg, NULL);
        int rc = obs_engine_startup(&eng);
        CHECK(chmod(p_therm, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(!eng.st.session_handled);
        CHECK(eng.st.retry_needed);
        CHECK(eng.st.last_action == OBS_ACT_PPS_DIV2_UNBLOCK);
        /* Existing stricter 6000000uA cap MUST remain completely untouched and verified MUST stay 0 */
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 6000000);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);
    } else {
        PERM_TEST_SKIP("p0_06_writeonly_0222_thermal_preserve_6000000");
    }

    /* 1b. Negative malformed wired_chg_curr rejected fail-closed */
    {
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "-500\n") == 0);
        obs_engine_t eng;
        obs_engine_init(&eng, &cfg, NULL);
        CHECK(obs_engine_startup(&eng) == -EINVAL);
        CHECK(!eng.st.session_handled);
        CHECK(eng.st.retry_needed);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);
    }

    /* 2a. Restart with verified=1 + 65W APDO + unwritable thermal node -> NEVER set session_handled, demote verified=0 */
    if (geteuid() != 0) {
        PERM_TEST_RECORD("p0_06_restart_verified1_fault_matrix_0444_0000");
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(chmod(p_therm, 0444) == 0);

        obs_engine_t eng;
        obs_engine_init(&eng, &cfg, NULL);
        int rc = obs_engine_startup(&eng);
        CHECK(chmod(p_therm, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(!eng.st.session_handled);
        CHECK(eng.st.retry_needed);
        /* Demoted out of DIV_4 to confirmed conservative state */
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        CHECK(eng.st.last_action == OBS_ACT_PPS_DIV2_UNBLOCK);
        /* Next event after recovery cleanly establishes 12200000uA guard and commits */
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.session_handled);
        CHECK(!eng.st.retry_needed);
        CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
        obs_engine_destroy(&eng);

        /* 2b. Restart with verified=1 where BOTH thermal and verified are read-only -> keep pending ocp_guard_required_ua */
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(chmod(p_therm, 0444) == 0);
        CHECK(chmod(p_ver, 0444) == 0);
        obs_engine_init(&eng, &cfg, NULL);
        rc = obs_engine_startup(&eng);
        CHECK(chmod(p_therm, 0644) == 0);
        CHECK(chmod(p_ver, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(!eng.st.session_handled);
        CHECK(eng.st.retry_needed);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        /* Retry after recovery succeeds */
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.session_handled && !eng.st.retry_needed);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
        obs_engine_destroy(&eng);

        /* 2c. Restart with verified=1 + unreadable caps_info -> NEVER set session_handled, apply conservative cap (11200000uA) */
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(chmod(p_caps, 0000) == 0);
        obs_engine_init(&eng, &cfg, NULL);
        rc = obs_engine_startup(&eng);
        CHECK(chmod(p_caps, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(!eng.st.session_handled);
        CHECK(eng.st.retry_needed);
        /* Conservative 3000mA floor guard (3000*4 - 800 = 11200mA = 11200000uA) applied while caps unreadable */
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
        /* Once caps_info becomes readable, retry completes without raising stricter cap */
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.session_handled && !eng.st.retry_needed);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
        obs_engine_destroy(&eng);

        /* 2d. Restart with verified=1 + unreadable caps_info + unwritable thermal -> demotes verified=0 */
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(chmod(p_caps, 0000) == 0);
        CHECK(chmod(p_therm, 0444) == 0);
        obs_engine_init(&eng, &cfg, NULL);
        rc = obs_engine_startup(&eng);
        CHECK(chmod(p_caps, 0644) == 0);
        CHECK(chmod(p_therm, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(!eng.st.session_handled);
        CHECK(eng.st.retry_needed);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);

        /* 2e. Restart with verified=1 + unreadable caps_info -> conservative 11200000uA, then caps=100W 5A releases cap */
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "3 3300 21000 5000\n") == 0);
        CHECK(chmod(p_caps, 0000) == 0);
        obs_engine_init(&eng, &cfg, NULL);
        rc = obs_engine_startup(&eng);
        CHECK(chmod(p_caps, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(!eng.st.session_handled && eng.st.retry_needed);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);

        /* Restore 65W APDO for test 2f & 3 */
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "3 3300 21000 3250\n") == 0);
    } else {
        PERM_TEST_SKIP("p0_06_restart_verified1_fault_matrix_0444_0000");
    }

    /*
     * 2f (Codex baseline.1 Cond 2): Restart with verified=1 and header-only OR truncated caps_info
     * MUST NEVER set has_caps_info=true or session_handled=true; must apply conservative 11200000uA
     * guard + retry_needed=true and converge once valid caps_info appears.
     */
    {
        const char *bad_caps_cases[2] = {
            "remote_src_cap(type, vmin, vmax, ioper):\n",
            "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 21000\n"
        };
        const int exp_rcs[2] = { -ENODATA, -EBADMSG };
        for (size_t k = 0u; k < 2u; ++k) {
            obs_engine_t eng;
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "1\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO, bad_caps_cases[k]) == 0);
            obs_engine_init(&eng, &cfg, NULL);
            CHECK(obs_engine_startup(&eng) == exp_rcs[k]);
            CHECK(!eng.st.session_handled);
            CHECK(eng.st.retry_needed);
            CHECK(eng.st.ocp_guard_active);
            CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            /* Once complete 65W caps_info arrives, retry converges cleanly */
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n"
                                    "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);
            CHECK(obs_engine_on_event(&eng) == 0);
            CHECK(eng.st.session_handled && !eng.st.retry_needed);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            obs_engine_destroy(&eng);
        }
    }

    /*
     * 2g (Codex baseline.2 B1-i): Fresh plug-in with verified=0 + PD_PPS + header-only/truncated
     * caps_info MUST NEVER finalize session (session_handled=false, retry_needed=true) or write
     * verified=1 / verify_process=1; must apply conservative 11200000uA guard and only converge
     * once a valid non-empty caps_info table is written (releasing conservative cap on 5A or DIV_2).
     */
    {
        const char *bad_caps_cases[2] = {
            "remote_src_cap(type, vmin, vmax, ioper):\n",
            "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 21000\n"
        };
        const int exp_rcs[2] = { -ENODATA, -EBADMSG };
        for (size_t k = 0u; k < 2u; ++k) {
            obs_engine_t eng;
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO, bad_caps_cases[k]) == 0);
            obs_engine_init(&eng, &cfg, NULL);
            CHECK(obs_engine_startup(&eng) == exp_rcs[k]);
            CHECK(!eng.st.session_handled);
            CHECK(eng.st.retry_needed);
            CHECK(eng.st.ocp_guard_active);
            CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
            /* Repeated retry while caps_info stays empty/truncated MUST keep pending state */
            CHECK(obs_engine_on_event(&eng) == exp_rcs[k]);
            CHECK(!eng.st.session_handled && eng.st.retry_needed);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
            /* Valid 65W caps_info arrives -> completes auth while keeping conservative <=12200000uA cap */
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n"
                                    "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);
            CHECK(obs_engine_on_event(&eng) == 0);
            CHECK(eng.st.session_handled && !eng.st.retry_needed);
            CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            obs_engine_destroy(&eng);
        }

        /* Valid 100W 5A and 11V/5A DIV_2 arrival after empty-caps conservative guard releases 11200000uA -> 0 */
        const char *follow_caps[2] = {
            "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 21000 5000\n",
            "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 11000 5000\n"
        };
        const obs_action_t follow_act[2] = { OBS_ACT_PPS_DIV4_FULL, OBS_ACT_PPS_DIV2_UNBLOCK };
        const int64_t follow_ver[2] = { 1, 0 };
        for (size_t k = 0u; k < 2u; ++k) {
            obs_engine_t eng;
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);
            obs_engine_init(&eng, &cfg, NULL);
            CHECK(obs_engine_startup(&eng) == -ENODATA);
            CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO, follow_caps[k]) == 0);
            CHECK(obs_engine_on_event(&eng) == 0);
            CHECK(eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
            CHECK(eng.st.last_action == follow_act[k]);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == follow_ver[k]);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
            obs_engine_destroy(&eng);
        }
    }

    /*
     * 2h (Codex baseline.2 B1-ii): Restart with verified=1 + header-only caps_info + unwritable
     * thermal node (0444) demotes to verified=0; subsequent consecutive retries while caps_info
     * stays header-only MUST stay conservative & pending (NEVER set session_handled=true or
     * retry_needed=false) both before and after thermal node becomes writable again.
     */
    if (geteuid() != 0) {
        PERM_TEST_RECORD("p0_06_demoted_v0_empty_caps_0444_retry");
        obs_engine_t eng;
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);
        CHECK(chmod(p_therm, 0444) == 0);

        obs_engine_init(&eng, &cfg, NULL);
        /* Step 1: verified=1 + header-only caps + 0444 thermal -> demotes verified=0, keeps pending */
        int rc = obs_engine_startup(&eng);
        CHECK(rc == -ENODATA);
        CHECK(!eng.st.session_handled && eng.st.retry_needed);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);

        /* Step 2: Consecutive retries at verified=0 while thermal still 0444 & caps still empty */
        for (int attempt = 0; attempt < 3; ++attempt) {
            rc = obs_engine_on_event(&eng);
            CHECK(rc == -ENODATA);
            CHECK(!eng.st.session_handled && eng.st.retry_needed);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
        }

        /* Step 3: Thermal becomes writable (0644), caps still header-only -> applies 11200000uA, stays pending */
        CHECK(chmod(p_therm, 0644) == 0);
        for (int attempt = 0; attempt < 2; ++attempt) {
            rc = obs_engine_on_event(&eng);
            CHECK(rc == -ENODATA);
            CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
        }

        /* Step 4: Valid 65W caps_info arrives -> finally completes auth */
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.session_handled && !eng.st.retry_needed && eng.st.ocp_guard_active);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
        obs_engine_destroy(&eng);
    } else {
        PERM_TEST_SKIP("p0_06_demoted_v0_empty_caps_0444_retry");
    }

    /*
     * 2i (Codex baseline.3 B1-R1): High-SOC (--max-soc 70, SOC=71) + verified=0 + PD_PPS +
     * header-only/truncated caps_info MUST NOT early-return 0 before missing-caps fail-closed
     * protection: must apply 11200000uA conservative guard, set session_handled=false,
     * retry_needed=true, return negative error, and perform zero verified=1/verify_process=1
     * writes; when valid caps_info later arrives while SOC stays 71, must NOT start new auth
     * and must safely release the temporary conservative guard (retaining guard + retry on 0444).
     */
    {
        const char *bad_caps_cases[2] = {
            "remote_src_cap(type, vmin, vmax, ioper):\n",
            "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 21000\n"
        };
        const int exp_rcs[2] = { -ENODATA, -EBADMSG };
        obs_config_t soc_cfg = cfg;
        soc_cfg.max_unlock_soc_pct = 70u;

        for (size_t k = 0u; k < 2u; ++k) {
            obs_engine_t eng;
            CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO, bad_caps_cases[k]) == 0);

            obs_engine_init(&eng, &soc_cfg, NULL);
            CHECK(obs_engine_startup(&eng) == exp_rcs[k]);
            CHECK(!eng.st.session_handled);
            CHECK(eng.st.retry_needed);
            CHECK(eng.st.ocp_guard_active);
            CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
            CHECK(eng.st.soc_guard_blocked_count == 0u);
            CHECK(eng.io.write_ops == 1u); /* Only wired_chg_curr=11200000; fg authentic already 1, zero verified/verify_process writes */
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);

            /* Repeated event while SOC=71 and caps still empty/truncated stays protected & pending with zero writes */
            CHECK(obs_engine_on_event(&eng) == exp_rcs[k]);
            CHECK(eng.io.write_ops == 1u);
            CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);

            /* Valid 65W caps arrive while SOC is still 71 -> no new auth, only temporary guard release write */
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n"
                                    "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);
            CHECK(obs_engine_on_event(&eng) == 0);
            CHECK(eng.io.write_ops == 2u); /* Only wired_chg_curr=0 release; zero verified/verify_process writes */
            CHECK(!eng.st.session_handled);
            CHECK(!eng.st.retry_needed);
            CHECK(!eng.st.ocp_guard_active);
            CHECK(eng.st.ocp_guard_required_ua == 0);
            CHECK(eng.st.last_action == OBS_ACT_SOC_GUARD_BLOCK);
            CHECK(eng.st.soc_guard_blocked_count == 1u);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);

            /* Once SOC drops below threshold (65%), normal 65W OCP-guarded unlock succeeds */
            CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "65\n") == 0);
            CHECK(obs_engine_on_event(&eng) == 0);
            CHECK(eng.st.session_handled && !eng.st.retry_needed && eng.st.ocp_guard_active);
            CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
            obs_engine_destroy(&eng);
        }

        /* FIXED_PD_UNBLOCK -> late PD_PPS with header-only caps at SOC=71 withdraws session & protects */
        {
            obs_engine_t eng;
            CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "USB_PD\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "65\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n") == 0);
            obs_engine_init(&eng, &soc_cfg, NULL);
            CHECK(obs_engine_startup(&eng) == 0);
            CHECK(eng.st.session_handled && eng.st.last_action == OBS_ACT_FIXED_PD_UNBLOCK);

            CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);
            CHECK(obs_engine_on_event(&eng) == -ENODATA);
            CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);

            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n"
                                    "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);
            CHECK(obs_engine_on_event(&eng) == 0);
            CHECK(!eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
            CHECK(eng.st.last_action == OBS_ACT_SOC_GUARD_BLOCK);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
            obs_engine_destroy(&eng);
        }

        if (geteuid() != 0) {
            PERM_TEST_RECORD("p0_06_b1r1_high_soc_release_0444_retry");
            obs_engine_t eng;
            CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);
            obs_engine_init(&eng, &soc_cfg, NULL);
            CHECK(obs_engine_startup(&eng) == -ENODATA);
            CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);

            /* Valid caps arrive while SOC=71 but thermal node is 0444 -> release fails, keep guard & retry */
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n"
                                    "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);
            CHECK(chmod(p_therm, 0444) == 0);
            int rel_fail_rc = obs_engine_on_event(&eng);
            CHECK(chmod(p_therm, 0644) == 0);
            CHECK(rel_fail_rc == -EACCES);
            CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
            CHECK(eng.st.ocp_release_fail_count >= 1u);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);

            /* Once thermal node recovers 0644 -> releases cleanly to 0 and clears retry_needed */
            CHECK(obs_engine_on_event(&eng) == 0);
            CHECK(!eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
            CHECK(eng.st.last_action == OBS_ACT_SOC_GUARD_BLOCK);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
            obs_engine_destroy(&eng);
        } else {
            PERM_TEST_SKIP("p0_06_b1r1_high_soc_release_0444_retry");
        }
        CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "50\n") == 0);
    }

    /*
     * 2j (Codex baseline.3 B1-R2): Already-handled DIV_4 (65W and 100W 5A) and DIV_2 PPS
     * sessions MUST unconditionally re-validate caps_info on refresh; if caps_info degrades
     * to header-only/truncated, MUST withdraw session_handled=false, maintain conservative
     * protection, and NEVER clear retry_needed=false (even after thermal node recovers from
     * 0444 to 0644) until valid caps_info is restored.
     */
    if (geteuid() != 0) {
        PERM_TEST_RECORD("p0_06_b1r2_div4_65w_caps_degrade_0444_retry");
        /* 2j-1a: Completed 65W DIV_4 -> re-enforce fails on 15600000+0444 -> caps degrade + 0644 recovery */
        obs_engine_t eng;
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);
        obs_engine_init(&eng, &cfg, NULL);
        CHECK(obs_engine_startup(&eng) == 0);
        CHECK(eng.st.session_handled && !eng.st.retry_needed && eng.st.ocp_guard_active);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);

        /* Thermal spike + 0444 sets retry_needed=true while session_handled stays true */
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
        CHECK(chmod(p_therm, 0444) == 0);
        int erc = obs_engine_on_event(&eng);
        CHECK(erc == -EACCES);
        CHECK(eng.st.session_handled && eng.st.retry_needed);

        /* Degrade caps_info to header-only and recover thermal to 0644 -> MUST NOT clear retry_needed! */
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);
        CHECK(chmod(p_therm, 0644) == 0);
        CHECK(obs_engine_on_event(&eng) == -ENODATA);
        CHECK(!eng.st.session_handled);
        CHECK(eng.st.retry_needed);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_prev_ua == 0);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);

        /* Second refresh while still header-only keeps retry_needed=true & conservative 11200000uA */
        CHECK(obs_engine_on_event(&eng) == -ENODATA);
        CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);

        /* Restore valid 65W caps_info -> converges cleanly */
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.session_handled && !eng.st.retry_needed && eng.st.ocp_guard_active);
        CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);

        /* 2j-1b: Completed 65W DIV_4 degrades while thermal is 0444 -> demotes verified=0, then 0644 stays pending */
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "12200000\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);
        CHECK(chmod(p_therm, 0444) == 0);
        erc = obs_engine_on_event(&eng);
        CHECK(chmod(p_therm, 0644) == 0);
        CHECK(erc == -ENODATA);
        CHECK(!eng.st.session_handled && eng.st.retry_needed);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);

        /* Thermal becomes 0644 while caps still header-only -> applies 11200000uA, stays pending */
        CHECK(obs_engine_on_event(&eng) == -ENODATA);
        CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);

        /* Valid 65W caps restored -> re-commits cleanly */
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.session_handled && !eng.st.retry_needed && eng.st.ocp_guard_active);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
        obs_engine_destroy(&eng);
    } else {
        PERM_TEST_SKIP("p0_06_b1r2_div4_65w_caps_degrade_0444_retry");
    }

    /* 2j-2: Completed 100W 5A DIV_4 (uncapped) caps degrade -> conservative 11200000uA -> valid 5A releases to 0 */
    {
        obs_engine_t eng;
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "0 5000 5000 3000\n3 3300 21000 5000\n") == 0);
        obs_engine_init(&eng, &cfg, NULL);
        CHECK(obs_engine_startup(&eng) == 0);
        CHECK(eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
        CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_FULL);

        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);
        CHECK(obs_engine_on_event(&eng) == -ENODATA);
        CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);

        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "0 5000 5000 3000\n3 3300 21000 5000\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);
    }

    /* 2j-3: Completed 11V/5A DIV_2 PPS session caps degrade (0444 -> 0644 -> valid DIV_2 recovery) */
    if (geteuid() != 0) {
        PERM_TEST_RECORD("p0_06_b1r2_div2_caps_degrade_0444_retry");
        obs_engine_t eng;
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "0 5000 5000 3000\n3 3300 11000 5000\n") == 0);
        obs_engine_init(&eng, &cfg, NULL);
        CHECK(obs_engine_startup(&eng) == 0);
        CHECK(eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
        CHECK(eng.st.last_action == OBS_ACT_PPS_DIV2_UNBLOCK);

        /* Degrade caps_info to header-only while thermal is 0444 -> withdraws session, retry_needed=true */
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);
        CHECK(chmod(p_therm, 0444) == 0);
        int drc = obs_engine_on_event(&eng);
        CHECK(chmod(p_therm, 0644) == 0);
        CHECK(drc == -ENODATA);
        CHECK(!eng.st.session_handled && eng.st.retry_needed);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);

        /* Thermal recovers 0644 while caps still header-only -> applies 11200000uA, stays pending */
        CHECK(obs_engine_on_event(&eng) == -ENODATA);
        CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);

        /* Valid 11V/5A DIV_2 caps restored -> releases 11200000uA -> 0 and converges cleanly */
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "0 5000 5000 3000\n3 3300 11000 5000\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
        CHECK(eng.st.last_action == OBS_ACT_PPS_DIV2_UNBLOCK);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);

        /* Direct degradation with writable thermal + truncated caps also withdraws & protects */
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "0 5000 5000 3000\n3 3300 11000\n") == 0);
        CHECK(obs_engine_on_event(&eng) == -EBADMSG);
        CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "0 5000 5000 3000\n3 3300 11000 5000\n") == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
        CHECK(eng.st.last_action == OBS_ACT_PPS_DIV2_UNBLOCK);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);
    } else {
        PERM_TEST_SKIP("p0_06_b1r2_div2_caps_degrade_0444_retry");
    }

    /* Restore 65W APDO for step 3 */
    CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                            "remote_src_cap(type, vmin, vmax, ioper):\n"
                            "3 3300 21000 3250\n") == 0);

    /* 3. Unconditional post-commit readback verification even when ocp_guard_active == true */
    {
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        obs_engine_t eng;
        obs_engine_init(&eng, &cfg, NULL);
        CHECK(obs_engine_startup(&eng) == 0);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_applied_ua == 12200000);
        CHECK(eng.st.ocp_post_commit_verify_count == 1u);
        CHECK(eng.st.session_handled && !eng.st.retry_needed);

        /* Post-handled enforcement failure MUST NOT be silently swallowed */
        if (geteuid() != 0) {
            PERM_TEST_RECORD("p0_06_post_handled_reenforce_0444");
            CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
            CHECK(chmod(p_therm, 0444) == 0);
            int erc = obs_engine_on_event(&eng);
            CHECK(chmod(p_therm, 0644) == 0);
            CHECK(erc == -EACCES);
            CHECK(eng.st.retry_needed);
            /* Once writable again, re-enforcement succeeds and clears retry_needed */
            CHECK(obs_engine_on_event(&eng) == 0);
            CHECK(!eng.st.retry_needed);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
        } else {
            PERM_TEST_SKIP("p0_06_post_handled_reenforce_0444");
        }
        obs_engine_destroy(&eng);
    }

    /*
     * 3b (Codex baseline.1 Cond 4-iii): Inject thermal cap spike / read error AT THE EXACT INSTANT
     * verified=1 is committed, proving unconditional post-commit enforce_ocp_guard_if_raised()
     * genuinely catches and handles anomalies.
     */
    {
        /* 3b-1: Synchronous kernel spike to 15600000uA on verified=1 -> clamped back to 12200000uA */
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        test_post_write_fault_t spike = {
            .root = root,
            .watch_rel = OBS_PATH_PD_VERIFIED,
            .watch_val = 1,
            .mutate_rel = OBS_PATH_THERMAL_WIRED_UA,
            .mutate_content = "15600000\n",
            .mutate_chmod_mode = -1,
            .oneshot = true,
            .fired_count = 0u,
        };
        obs_config_t hcfg = cfg;
        hcfg.post_write_hook_fn = test_post_write_fault_cb;
        hcfg.post_write_hook_user = &spike;
        obs_engine_t eng;
        obs_engine_init(&eng, &hcfg, NULL);
        CHECK(obs_engine_startup(&eng) == 0);
        CHECK(spike.fired_count == 1u);
        CHECK(eng.st.ocp_post_commit_verify_count == 1u);
        CHECK(eng.st.ocp_guard_active && eng.st.ocp_guard_applied_ua == 12200000);
        CHECK(eng.st.session_handled && !eng.st.retry_needed);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
        obs_engine_destroy(&eng);
    }

    if (geteuid() != 0) {
        PERM_TEST_RECORD("p0_06_post_commit_verified1_spike_0444_and_read_0000");
        /* 3b-2: Synchronous spike to 15600000uA + read-only 0444 on verified=1 -> catch -EACCES & demote */
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        test_post_write_fault_t spike_ro = {
            .root = root,
            .watch_rel = OBS_PATH_PD_VERIFIED,
            .watch_val = 1,
            .mutate_rel = OBS_PATH_THERMAL_WIRED_UA,
            .mutate_content = "15600000\n",
            .mutate_chmod_mode = 0444,
            .oneshot = true,
            .fired_count = 0u,
        };
        obs_config_t hcfg = cfg;
        hcfg.post_write_hook_fn = test_post_write_fault_cb;
        hcfg.post_write_hook_user = &spike_ro;
        obs_engine_t eng;
        obs_engine_init(&eng, &hcfg, NULL);
        int rc = obs_engine_startup(&eng);
        CHECK(chmod(p_therm, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(spike_ro.fired_count == 1u);
        CHECK(eng.st.ocp_post_commit_verify_count == 1u);
        CHECK(!eng.st.session_handled && eng.st.retry_needed);
        /* Demoted verified=0 immediately, and guard remains pending while thermal write failed */
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        CHECK(eng.st.ocp_guard_active);
        obs_engine_destroy(&eng);

        /* 3b-3: Synchronous chmod 0000 (read error) on verified=1 -> catch -EACCES & demote */
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        test_post_write_fault_t rd_err = {
            .root = root,
            .watch_rel = OBS_PATH_PD_VERIFIED,
            .watch_val = 1,
            .mutate_rel = OBS_PATH_THERMAL_WIRED_UA,
            .mutate_content = NULL,
            .mutate_chmod_mode = 0000,
            .oneshot = true,
            .fired_count = 0u,
        };
        hcfg.post_write_hook_user = &rd_err;
        obs_engine_init(&eng, &hcfg, NULL);
        rc = obs_engine_startup(&eng);
        CHECK(chmod(p_therm, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(rd_err.fired_count == 1u);
        CHECK(eng.st.ocp_post_commit_verify_count == 1u);
        CHECK(!eng.st.session_handled && eng.st.retry_needed);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        CHECK(eng.st.ocp_guard_active);
        obs_engine_destroy(&eng);
    } else {
        PERM_TEST_SKIP("p0_06_post_commit_verified1_spike_0444_and_read_0000");
    }

    /*
     * 4 (Codex baseline.4 B1-R3): Post-write readback failure or mismatch inside
     * apply_ocp_thermal_guard() (and sibling enforce_ocp_guard_if_raised()) MUST still
     * latch recoverable guard state (ocp_guard_active=true, initial ocp_guard_prev_ua,
     * ocp_guard_applied_ua=target_ua) BEFORE returning the readback error, so demotion
     * and high-SOC recovery NEVER skip restoring wired_chg_curr and NEVER clear
     * retry_needed=false until write+readback confirm release.
     */
    {
        obs_config_t soc_cfg = cfg;
        soc_cfg.max_unlock_soc_pct = 70u;

        /* 4a: Readback mismatch (11200000 write succeeds, immediate readback sees 15600000) */
        {
            CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);

            test_b1r3_audit_hook_t mm_hook;
            memset(&mm_hook, 0, sizeof(mm_hook));
            mm_hook.root = root;
            mm_hook.watch_rel = OBS_PATH_THERMAL_WIRED_UA;
            mm_hook.watch_val = 11200000;
            mm_hook.mutate_rel = OBS_PATH_THERMAL_WIRED_UA;
            mm_hook.mutate_content = "15600000\n";
            mm_hook.mutate_chmod_mode = -1;
            mm_hook.mutate_chmod_mode2 = -1;
            mm_hook.oneshot = true;

            obs_config_t hcfg = soc_cfg;
            hcfg.post_write_hook_fn = test_b1r3_audit_hook_cb;
            hcfg.post_write_hook_user = &mm_hook;

            obs_engine_t eng;
            obs_engine_init(&eng, &hcfg, NULL);
            CHECK(obs_engine_startup(&eng) == -ENODATA);
            CHECK(mm_hook.fired_count == 1u);
            /* Demote->release saw ocp_guard_active==true and immediately restored 15600000 -> 0 */
            CHECK(mm_hook.thermal_write_count == 2u);
            CHECK(mm_hook.last_thermal_write_val == 0);
            CHECK(!mm_hook.saw_verified_nonzero && !mm_hook.saw_verify_proc_nonzero);
            CHECK(mm_hook.total_writes == (eng.io.write_ops - eng.io.write_errors));
            CHECK(!eng.st.session_handled && eng.st.retry_needed);
            CHECK(!eng.st.ocp_guard_active);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);

            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n"
                                    "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);
            CHECK(obs_engine_on_event(&eng) == 0);
            CHECK(!eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
            CHECK(eng.st.last_action == OBS_ACT_SOC_GUARD_BLOCK);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
            CHECK(!mm_hook.saw_verified_nonzero && !mm_hook.saw_verify_proc_nonzero);
            CHECK(mm_hook.total_writes == (eng.io.write_ops - eng.io.write_errors));
            obs_engine_destroy(&eng);
        }

        if (geteuid() != 0) {
            PERM_TEST_RECORD("p0_06_b1r3_apply_readback_fail_retain_and_release");

            /*
             * 4b (Exact Codex B1-R3 sequence):
             * SOC=71, max_soc=70, verified=0, PD_PPS, header-only caps_info, initial
             * wired_chg_curr=0 -> apply writes 11200000 then immediate post-write readback
             * fails (chmod 0000) -> MUST latch ocp_guard_active=true, ocp_guard_prev_ua=0,
             * retry_needed=true even across demotion release read/write faults -> once
             * thermal recovers 0644 and valid caps_info arrives (SOC still 71), MUST restore
             * wired_chg_curr back to 0 with readback confirmation, clear guard & retry_needed,
             * and perform zero verified=1 / verify_process=1 writes end-to-end.
             */
            {
                CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                        "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);

                test_b1r3_audit_hook_t r3_hook;
                memset(&r3_hook, 0, sizeof(r3_hook));
                r3_hook.root = root;
                r3_hook.watch_rel = OBS_PATH_THERMAL_WIRED_UA;
                r3_hook.watch_val = 11200000;
                r3_hook.mutate_rel = OBS_PATH_THERMAL_WIRED_UA;
                r3_hook.mutate_content = NULL;
                r3_hook.mutate_chmod_mode = 0000;
                r3_hook.mutate_chmod_mode2 = -1;
                r3_hook.oneshot = true;

                obs_config_t hcfg = soc_cfg;
                hcfg.post_write_hook_fn = test_b1r3_audit_hook_cb;
                hcfg.post_write_hook_user = &r3_hook;

                obs_engine_t eng;
                obs_engine_init(&eng, &hcfg, NULL);
                int rc = obs_engine_startup(&eng);
                CHECK(rc == -ENODATA);
                CHECK(r3_hook.fired_count == 1u);
                CHECK(r3_hook.thermal_write_count == 1u);
                CHECK(r3_hook.last_thermal_write_val == 11200000);
                CHECK(!r3_hook.saw_verified_nonzero && !r3_hook.saw_verify_proc_nonzero);
                CHECK(r3_hook.total_writes == (eng.io.write_ops - eng.io.write_errors));
                CHECK(!eng.st.session_handled);
                CHECK(eng.st.retry_needed);
                CHECK(eng.st.ocp_guard_active);
                CHECK(eng.st.ocp_guard_prev_ua == 0);
                CHECK(eng.st.ocp_guard_applied_ua == 11200000);
                CHECK(eng.st.ocp_guard_required_ua == 11200000);
                CHECK(eng.st.ocp_release_fail_count >= 1u);

                /* Repeated event while thermal still 0000 & caps header-only keeps guard & retry */
                CHECK(obs_engine_on_event(&eng) == -ENODATA);
                CHECK(!eng.st.session_handled && eng.st.retry_needed);
                CHECK(eng.st.ocp_guard_active && eng.st.ocp_guard_prev_ua == 0);
                CHECK(eng.st.ocp_release_fail_count >= 2u);

                /* Valid 65W caps arrive (SOC still 71) while thermal still 0000 -> MUST keep guard & retry */
                CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                        "remote_src_cap(type, vmin, vmax, ioper):\n"
                                        "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);
                CHECK(obs_engine_on_event(&eng) == -EACCES);
                CHECK(!eng.st.session_handled && eng.st.retry_needed);
                CHECK(eng.st.ocp_guard_active && eng.st.ocp_guard_prev_ua == 0);
                CHECK(eng.st.ocp_release_fail_count >= 3u);

                /* Thermal flips to 0444 (readable 11200000, unwritable) -> still retains guard & retry */
                CHECK(chmod(p_therm, 0444) == 0);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
                rc = obs_engine_on_event(&eng);
                CHECK(chmod(p_therm, 0644) == 0);
                CHECK(rc == -EACCES);
                CHECK(!eng.st.session_handled && eng.st.retry_needed);
                CHECK(eng.st.ocp_guard_active && eng.st.ocp_guard_prev_ua == 0);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);

                /* Thermal recovers 0644 with valid caps (SOC still 71) -> restores 0, verifies 0, clears retry */
                CHECK(obs_engine_on_event(&eng) == 0);
                CHECK(!eng.st.session_handled);
                CHECK(!eng.st.retry_needed);
                CHECK(!eng.st.ocp_guard_active);
                CHECK(eng.st.ocp_guard_prev_ua == 0);
                CHECK(eng.st.ocp_guard_applied_ua == 0);
                CHECK(eng.st.ocp_guard_required_ua == 0);
                CHECK(eng.st.last_action == OBS_ACT_SOC_GUARD_BLOCK);
                CHECK(eng.st.soc_guard_blocked_count == 1u);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
                CHECK(r3_hook.thermal_write_count == 2u);
                CHECK(r3_hook.last_thermal_write_val == 0);
                CHECK(!r3_hook.saw_verified_nonzero && !r3_hook.saw_verify_proc_nonzero);
                CHECK(r3_hook.total_writes == (eng.io.write_ops - eng.io.write_errors));
                obs_engine_destroy(&eng);
            }

            /*
             * 4c: Non-zero initial wired_chg_curr (13500000) preserved across apply write-then-0222
             * readback fault and restored back to 13500000 (not 0) on high-SOC valid-caps recovery.
             */
            {
                CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "13500000\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                        "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);

                test_b1r3_audit_hook_t nz_hook;
                memset(&nz_hook, 0, sizeof(nz_hook));
                nz_hook.root = root;
                nz_hook.watch_rel = OBS_PATH_THERMAL_WIRED_UA;
                nz_hook.watch_val = 11200000;
                nz_hook.mutate_rel = OBS_PATH_THERMAL_WIRED_UA;
                nz_hook.mutate_chmod_mode = 0222;
                nz_hook.mutate_chmod_mode2 = -1;
                nz_hook.oneshot = true;

                obs_config_t hcfg = soc_cfg;
                hcfg.post_write_hook_fn = test_b1r3_audit_hook_cb;
                hcfg.post_write_hook_user = &nz_hook;

                obs_engine_t eng;
                obs_engine_init(&eng, &hcfg, NULL);
                int rc = obs_engine_startup(&eng);
                CHECK(chmod(p_therm, 0644) == 0);
                CHECK(rc == -ENODATA);
                CHECK(nz_hook.fired_count == 1u);
                CHECK(!eng.st.session_handled && eng.st.retry_needed);
                CHECK(eng.st.ocp_guard_active);
                CHECK(eng.st.ocp_guard_prev_ua == 13500000);
                CHECK(eng.st.ocp_guard_applied_ua == 11200000);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);

                CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                        "remote_src_cap(type, vmin, vmax, ioper):\n"
                                        "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);
                CHECK(obs_engine_on_event(&eng) == 0);
                CHECK(!eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
                CHECK(eng.st.last_action == OBS_ACT_SOC_GUARD_BLOCK);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 13500000);
                CHECK(!nz_hook.saw_verified_nonzero && !nz_hook.saw_verify_proc_nonzero);
                CHECK(nz_hook.total_writes == (eng.io.write_ops - eng.io.write_errors));
                obs_engine_destroy(&eng);
            }

            /*
             * 4d (Sibling enforce_ocp_guard_if_raised() write-then-readback fault):
             * External stricter 8000000uA leaves ocp_guard_active=false during apply -> verified=1
             * spikes wired_chg_curr to 15600000uA -> enforce writes 12200000uA then hits 0000
             * readback fault -> MUST latch ocp_guard_active=true/prev_ua=0, retain across demotion
             * release fault, and cleanly restore to 0 once thermal recovers at SOC=71.
             */
            {
                CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "50\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "8000000\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                        "remote_src_cap(type, vmin, vmax, ioper):\n"
                                        "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);

                test_b1r3_audit_hook_t enf_hook;
                memset(&enf_hook, 0, sizeof(enf_hook));
                enf_hook.root = root;
                enf_hook.watch_rel = OBS_PATH_PD_VERIFIED;
                enf_hook.watch_val = 1;
                enf_hook.mutate_rel = OBS_PATH_THERMAL_WIRED_UA;
                enf_hook.mutate_content = "15600000\n";
                enf_hook.mutate_chmod_mode = -1;
                enf_hook.oneshot = true;
                enf_hook.watch_rel2 = OBS_PATH_THERMAL_WIRED_UA;
                enf_hook.watch_val2 = 12200000;
                enf_hook.mutate_rel2 = OBS_PATH_THERMAL_WIRED_UA;
                enf_hook.mutate_content2 = NULL;
                enf_hook.mutate_chmod_mode2 = 0000;
                enf_hook.oneshot2 = true;

                obs_config_t hcfg = soc_cfg;
                hcfg.post_write_hook_fn = test_b1r3_audit_hook_cb;
                hcfg.post_write_hook_user = &enf_hook;

                obs_engine_t eng;
                obs_engine_init(&eng, &hcfg, NULL);
                int rc = obs_engine_startup(&eng);
                CHECK(chmod(p_therm, 0644) == 0);
                CHECK(rc == -EACCES);
                CHECK(enf_hook.fired_count == 1u && enf_hook.fired_count2 == 1u);
                CHECK(!eng.st.session_handled && eng.st.retry_needed);
                CHECK(eng.st.ocp_guard_active);
                CHECK(eng.st.ocp_guard_prev_ua == 0);
                CHECK(eng.st.ocp_guard_applied_ua == 12200000);
                CHECK(eng.st.ocp_release_fail_count >= 1u);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);

                CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
                CHECK(obs_engine_on_event(&eng) == 0);
                CHECK(!eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
                CHECK(eng.st.last_action == OBS_ACT_SOC_GUARD_BLOCK);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
                obs_engine_destroy(&eng);
            }

            /*
             * 4e: Temporary missing-caps guard followed by late 0x2717 SVID arrival at high SOC
             * retains guard on 0444 release fault and cleanly restores 0 once writable.
             */
            {
                CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                        "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);

                obs_engine_t eng;
                obs_engine_init(&eng, &soc_cfg, NULL);
                CHECK(obs_engine_startup(&eng) == -ENODATA);
                CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);

                CHECK(write_file_create(root, OBS_PATH_PD_SVID, "2717\n") == 0);
                CHECK(chmod(p_therm, 0444) == 0);
                int rc = obs_engine_on_event(&eng);
                CHECK(chmod(p_therm, 0644) == 0);
                CHECK(rc == -EACCES);
                CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);

                CHECK(obs_engine_on_event(&eng) == 0);
                CHECK(!eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
                CHECK(eng.st.last_action == OBS_ACT_SOC_GUARD_BLOCK);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
                obs_engine_destroy(&eng);
            }

            /*
             * 4f (Codex baseline.5 B1-R4 exact counterexample):
             * 65W generic PPS authenticated (verified=1, wired_chg_curr=12200000, prev_ua=0)
             * -> SOC=71 (max_soc=70) + caps_info degrades to header-only (withdraws session_handled,
             * tightens OCP guard to 11200000, keeps verified=1 and retry_needed=true)
             * -> next event exposes late adapter_svid=0x2717 (verify_process=0):
             * MUST NEVER write wired_chg_curr back to 0 (keep <= 11200000), MUST keep
             * ocp_guard_active==true, verified==1, and retry_needed==true, MUST re-enforce if
             * wired_chg_curr is externally raised (and retain on 0444 thermal or 0000 verified
             * read faults), and MUST keep guard intact across BUSY_DEFER until SOC drops <=70
             * and genuine 0x2717 UVDM handshake succeeds and takes over.
             */
            PERM_TEST_RECORD("p0_06_b1r4_late_2717_verified1_high_soc_retain_guard");
            {
                CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "50\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_ADAPTER_ID, "27170096\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                        "remote_src_cap(type, vmin, vmax, ioper):\n"
                                        "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);

                test_b1r3_audit_hook_t r4_hook;
                memset(&r4_hook, 0, sizeof(r4_hook));
                r4_hook.root = root;
                r4_hook.mutate_chmod_mode = -1;
                r4_hook.mutate_chmod_mode2 = -1;

                obs_config_t hcfg = soc_cfg;
                hcfg.post_write_hook_fn = test_b1r3_audit_hook_cb;
                hcfg.post_write_hook_user = &r4_hook;

                obs_engine_t eng;
                obs_engine_init(&eng, &hcfg, NULL);

                /* Step 1: 65W generic PPS authenticated (verified=1, 12200000uA, prev_ua=0) */
                CHECK(obs_engine_startup(&eng) == 0);
                CHECK(eng.st.session_handled && !eng.st.retry_needed);
                CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
                CHECK(eng.st.ocp_guard_active);
                CHECK(eng.st.ocp_guard_prev_ua == 0);
                CHECK(eng.st.ocp_guard_applied_ua == 12200000);
                CHECK(eng.st.ocp_guard_required_ua == 12200000);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
                CHECK(!r4_hook.saw_thermal_zero_write);

                /* Step 2: SOC rises to 71 (>70) + caps_info degrades to header-only -> 11200000, verified=1 */
                CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                        "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);
                CHECK(obs_engine_on_event(&eng) == -ENODATA);
                CHECK(!eng.st.session_handled && eng.st.retry_needed);
                CHECK(eng.st.ocp_guard_active);
                CHECK(eng.st.ocp_guard_prev_ua == 0);
                CHECK(eng.st.ocp_guard_applied_ua == 11200000);
                CHECK(eng.st.ocp_guard_required_ua == 11200000);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
                CHECK(!r4_hook.saw_thermal_zero_write);

                /* Step 3: Late adapter_svid=0x2717 (verify_process=0) at SOC=71 while verified=1 */
                CHECK(write_file_create(root, OBS_PATH_PD_SVID, "2717\n") == 0);
                CHECK(obs_engine_on_event(&eng) == 0);
                CHECK(!r4_hook.saw_thermal_zero_write);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v > 0 && v <= 11200000);
                CHECK(v == 11200000);
                CHECK(eng.st.ocp_guard_active);
                CHECK(eng.st.ocp_guard_prev_ua == 0);
                CHECK(eng.st.ocp_guard_applied_ua == 11200000);
                CHECK(eng.st.ocp_guard_required_ua == 11200000);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
                CHECK(!eng.st.session_handled);
                CHECK(eng.st.retry_needed);
                CHECK(eng.st.last_action == OBS_ACT_SOC_GUARD_BLOCK);
                CHECK(eng.st.soc_guard_blocked_count == 1u);

                /* Step 4: External thermal spike to 15600000 MUST re-enforce 11200000 & keep retry_needed */
                CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
                CHECK(obs_engine_on_event(&eng) == 0);
                CHECK(!r4_hook.saw_thermal_zero_write);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
                CHECK(eng.st.ocp_guard_active && eng.st.ocp_guard_prev_ua == 0);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
                CHECK(!eng.st.session_handled && eng.st.retry_needed);
                CHECK(eng.st.last_action == OBS_ACT_SOC_GUARD_BLOCK);

                /* Step 5: Thermal spike + 0444 unwritable fails closed, keeps guard & retry, then recovers */
                CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
                CHECK(chmod(p_therm, 0444) == 0);
                int rc = obs_engine_on_event(&eng);
                CHECK(chmod(p_therm, 0644) == 0);
                CHECK(rc == -EACCES);
                CHECK(!r4_hook.saw_thermal_zero_write);
                CHECK(eng.st.ocp_guard_active && !eng.st.session_handled && eng.st.retry_needed);
                CHECK(obs_engine_on_event(&eng) == 0);
                CHECK(!r4_hook.saw_thermal_zero_write);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
                CHECK(eng.st.ocp_guard_active && !eng.st.session_handled && eng.st.retry_needed);

                /* Step 6: Unreadable verified (0000) MUST NOT release guard and MUST re-enforce raised cap */
                CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
                uint64_t held_before = eng.st.ocp_guard_held_on_err_count;
                CHECK(chmod(p_ver, 0000) == 0);
                rc = obs_engine_on_event(&eng);
                CHECK(chmod(p_ver, 0644) == 0);
                CHECK(rc == -EACCES);
                CHECK(!r4_hook.saw_thermal_zero_write);
                CHECK(eng.st.ocp_guard_active && !eng.st.session_handled && eng.st.retry_needed);
                CHECK(eng.st.ocp_guard_held_on_err_count == held_before + 1u);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);

                /* Step 7: SOC drops <=70 while SNK_TRANSITION_SINK defers -> guard still held intact */
                CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "65\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_TRANSITION_SINK\n") == 0);
                CHECK(obs_engine_on_event(&eng) == 0);
                CHECK(!r4_hook.saw_thermal_zero_write);
                CHECK(eng.st.last_action == OBS_ACT_BUSY_DEFER);
                CHECK(eng.st.ocp_guard_active && !eng.st.session_handled && eng.st.retry_needed);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);

                /* Step 8: SNK_Ready + genuine 0x2717 UVDM takeover cleanly releases temporary guard -> 0 */
                CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
                mock_kernel_ctx_t mk_r4;
                memset(&mk_r4, 0, sizeof(mk_r4));
                CHECK(snprintf(mk_r4.root, sizeof(mk_r4.root), "%s", root) < (int)sizeof(mk_r4.root));
                mk_r4.adapter_id = 0x27170096u;
                pthread_t tid_r4;
                CHECK(pthread_create(&tid_r4, NULL, mock_kernel_responder, &mk_r4) == 0);
                eng.cfg.sleep_ms_fn = NULL;
                eng.cfg.vdm_poll_interval_ms = 5u;
                eng.cfg.dr_swap_poll_interval_ms = 5u;
                rc = obs_engine_on_event(&eng);
                __atomic_store_n(&mk_r4.stop, 1, __ATOMIC_RELEASE);
                pthread_join(tid_r4, NULL);
                CHECK(rc == 0);
                CHECK(eng.st.last_action == OBS_ACT_MI_VDM_PROBE_OK);
                CHECK(eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
                CHECK(eng.st.ocp_guard_required_ua == 0);
                CHECK(r4_hook.saw_thermal_zero_write);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
                CHECK(mk_r4.saw_cmd7 && mk_r4.saw_cmd6);

                obs_engine_destroy(&eng);
                CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
            }
        } else {
            PERM_TEST_SKIP("p0_06_b1r3_apply_readback_fail_retain_and_release");
            PERM_TEST_SKIP("p0_06_b1r4_late_2717_verified1_high_soc_retain_guard");
        }

        /*
         * 4g (Codex baseline.5 Blocker A):
         * Active 11200000uA OCP guard takeover on late 0x2717 after SOC drops <=70,
         * where cmd=6 returns OBS_VDM_TIMEOUT (default reverse_authentication == 0):
         * MUST NOT treat timeout as verified_ok, MUST perform zero wired_chg_curr=0 writes,
         * MUST keep wired_chg_curr==11200000, ocp_guard_active==true, session_handled==false,
         * retry_needed==true; restoring cmd=6 -> OBS_VDM_OK on the next event cleanly completes
         * takeover and releases the guard back to 0.
         */
        {
            CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "50\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_ADAPTER_ID, "27170097\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n"
                                    "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);

            test_b1r3_audit_hook_t g_hook;
            memset(&g_hook, 0, sizeof(g_hook));
            g_hook.root = root;
            g_hook.mutate_chmod_mode = -1;
            g_hook.mutate_chmod_mode2 = -1;

            obs_config_t hcfg = soc_cfg;
            hcfg.post_write_hook_fn = test_b1r3_audit_hook_cb;
            hcfg.post_write_hook_user = &g_hook;

            obs_engine_t eng;
            obs_engine_init(&eng, &hcfg, NULL);

            /* 65W generic PPS verified=1 (12200000uA), then SOC=71 header-only caps -> 11200000uA */
            CHECK(obs_engine_startup(&eng) == 0);
            CHECK(eng.st.session_handled && eng.st.ocp_guard_active);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
            CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);
            CHECK(obs_engine_on_event(&eng) == -ENODATA);
            CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            CHECK(!g_hook.saw_thermal_zero_write);

            /* Late 0x2717 + SOC drops <=70 -> UVDM takeover where cmd=6 times out */
            CHECK(write_file_create(root, OBS_PATH_PD_SVID, "2717\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "65\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);

            mock_kernel_ctx_t mk_4g;
            memset(&mk_4g, 0, sizeof(mk_4g));
            CHECK(snprintf(mk_4g.root, sizeof(mk_4g.root), "%s", root) < (int)sizeof(mk_4g.root));
            mk_4g.adapter_id = 0x27170097u;
            mk_4g.timeout_cmd6 = true;
            pthread_t tid_4g;
            CHECK(pthread_create(&tid_4g, NULL, mock_kernel_responder, &mk_4g) == 0);
            eng.cfg.sleep_ms_fn = NULL;
            eng.cfg.vdm_poll_interval_ms = 5u;
            eng.cfg.dr_swap_poll_interval_ms = 5u;
            int rc = obs_engine_on_event(&eng);
            __atomic_store_n(&mk_4g.stop, 1, __ATOMIC_RELEASE);
            pthread_join(tid_4g, NULL);
            CHECK(rc == -ETIMEDOUT);
            CHECK(mk_4g.saw_cmd7 && mk_4g.saw_cmd6);
            CHECK(!g_hook.saw_thermal_zero_write);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            CHECK(eng.st.ocp_guard_active);
            CHECK(eng.st.ocp_guard_prev_ua == 0);
            CHECK(eng.st.ocp_guard_applied_ua == 11200000);
            CHECK(eng.st.ocp_guard_required_ua == 11200000);
            CHECK(!eng.st.session_handled && eng.st.retry_needed);
            CHECK(eng.st.last_action == OBS_ACT_MI_VDM_FAILED);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);

            /* External thermal spike + cmd=6 recovered to OBS_VDM_OK -> re-enforce then safely release to 0 */
            CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
            memset(&mk_4g, 0, sizeof(mk_4g));
            CHECK(snprintf(mk_4g.root, sizeof(mk_4g.root), "%s", root) < (int)sizeof(mk_4g.root));
            mk_4g.adapter_id = 0x27170097u;
            mk_4g.timeout_cmd6 = false;
            CHECK(pthread_create(&tid_4g, NULL, mock_kernel_responder, &mk_4g) == 0);
            rc = obs_engine_on_event(&eng);
            __atomic_store_n(&mk_4g.stop, 1, __ATOMIC_RELEASE);
            pthread_join(tid_4g, NULL);
            CHECK(rc == 0);
            CHECK(mk_4g.saw_cmd7 && mk_4g.saw_cmd6);
            CHECK(eng.st.last_action == OBS_ACT_MI_VDM_PROBE_OK);
            CHECK(eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
            CHECK(eng.st.ocp_guard_required_ua == 0);
            CHECK(g_hook.saw_thermal_zero_write);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
            obs_engine_destroy(&eng);

            /* Non-guard 0x2717 handshake with cmd=6 timeout also fails closed and allows retry */
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
            obs_config_t ng_cfg = soc_cfg;
            ng_cfg.sleep_ms_fn = NULL;
            ng_cfg.vdm_poll_interval_ms = 5u;
            ng_cfg.dr_swap_poll_interval_ms = 5u;
            obs_engine_init(&eng, &ng_cfg, NULL);
            memset(&mk_4g, 0, sizeof(mk_4g));
            CHECK(snprintf(mk_4g.root, sizeof(mk_4g.root), "%s", root) < (int)sizeof(mk_4g.root));
            mk_4g.adapter_id = 0x27170097u;
            mk_4g.timeout_cmd6 = true;
            CHECK(pthread_create(&tid_4g, NULL, mock_kernel_responder, &mk_4g) == 0);
            rc = obs_engine_startup(&eng);
            __atomic_store_n(&mk_4g.stop, 1, __ATOMIC_RELEASE);
            pthread_join(tid_4g, NULL);
            CHECK(rc == -ETIMEDOUT);
            CHECK(mk_4g.saw_cmd7 && mk_4g.saw_cmd6);
            CHECK(!eng.st.session_handled && eng.st.retry_needed);
            CHECK(eng.st.last_action == OBS_ACT_MI_VDM_FAILED);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);

            CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
            memset(&mk_4g, 0, sizeof(mk_4g));
            CHECK(snprintf(mk_4g.root, sizeof(mk_4g.root), "%s", root) < (int)sizeof(mk_4g.root));
            mk_4g.adapter_id = 0x27170097u;
            CHECK(pthread_create(&tid_4g, NULL, mock_kernel_responder, &mk_4g) == 0);
            rc = obs_engine_on_event(&eng);
            __atomic_store_n(&mk_4g.stop, 1, __ATOMIC_RELEASE);
            pthread_join(tid_4g, NULL);
            CHECK(rc == 0);
            CHECK(eng.st.session_handled && !eng.st.retry_needed);
            CHECK(eng.st.last_action == OBS_ACT_MI_VDM_PROBE_OK);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
            obs_engine_destroy(&eng);
            CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
        }

        /*
         * 4h (Codex baseline.5 Blocker B):
         * Active 11200000uA OCP guard takeover where all VDM steps return OBS_VDM_OK and
         * verify_process=1 was written, but clearing verify_process=0 in finalize: fails
         * (chmod 0444 injected on cmd=6): MUST perform zero wired_chg_curr=0 writes, keep
         * guard active (and re-enforce external spike 15600000 -> 11200000), keep
         * session_handled==false and retry_needed==true; after restoring chmod 0644 ONLY,
         * the next event clears verify_process=0, completes takeover, and safely releases
         * the guard back to 0.
         */
        if (geteuid() != 0) {
            PERM_TEST_RECORD("p0_06_b1r5_uvdm_vp_clear_fail_retain_guard");
            {
                char p_vp[OBS_PATH_MAX];
                CHECK(obs_join_sysroot(p_vp, sizeof(p_vp), root, OBS_PATH_PD_VERIFY_PROC) == 0);

                CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "50\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_ADAPTER_ID, "27170098\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                        "remote_src_cap(type, vmin, vmax, ioper):\n"
                                        "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);

                test_b1r3_audit_hook_t h_hook;
                memset(&h_hook, 0, sizeof(h_hook));
                h_hook.root = root;
                h_hook.mutate_chmod_mode = -1;
                h_hook.mutate_chmod_mode2 = -1;

                obs_config_t hcfg = soc_cfg;
                hcfg.post_write_hook_fn = test_b1r3_audit_hook_cb;
                hcfg.post_write_hook_user = &h_hook;

                obs_engine_t eng;
                obs_engine_init(&eng, &hcfg, NULL);

                /* 65W generic PPS verified=1 (12200000uA), then SOC=71 header-only caps -> 11200000uA */
                CHECK(obs_engine_startup(&eng) == 0);
                CHECK(eng.st.session_handled && eng.st.ocp_guard_active);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
                CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                        "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);
                CHECK(obs_engine_on_event(&eng) == -ENODATA);
                CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
                CHECK(!h_hook.saw_thermal_zero_write);

                /* Late 0x2717 + SOC<=70: all VDM steps OK, verify_process becomes 0444 right before finalize */
                CHECK(write_file_create(root, OBS_PATH_PD_SVID, "2717\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "65\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);

                mock_kernel_ctx_t mk_4h;
                memset(&mk_4h, 0, sizeof(mk_4h));
                CHECK(snprintf(mk_4h.root, sizeof(mk_4h.root), "%s", root) < (int)sizeof(mk_4h.root));
                mk_4h.adapter_id = 0x27170098u;
                mk_4h.chmod_vp_ro_on_cmd6 = true;
                pthread_t tid_4h;
                CHECK(pthread_create(&tid_4h, NULL, mock_kernel_responder, &mk_4h) == 0);
                eng.cfg.sleep_ms_fn = NULL;
                eng.cfg.vdm_poll_interval_ms = 5u;
                eng.cfg.dr_swap_poll_interval_ms = 5u;
                int rc = obs_engine_on_event(&eng);
                __atomic_store_n(&mk_4h.stop, 1, __ATOMIC_RELEASE);
                pthread_join(tid_4h, NULL);
                if (rc != -EACCES) {
                    (void)chmod(p_vp, 0644);
                }
                CHECK(rc == -EACCES);
                CHECK(mk_4h.saw_cmd7 && mk_4h.saw_cmd6 && mk_4h.saw_vp_one_before_cmd6);
                CHECK(!h_hook.saw_thermal_zero_write);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
                CHECK(eng.st.ocp_guard_active);
                CHECK(eng.st.ocp_guard_prev_ua == 0);
                CHECK(eng.st.ocp_guard_applied_ua == 11200000);
                CHECK(eng.st.ocp_guard_required_ua == 11200000);
                CHECK(!eng.st.session_handled && eng.st.retry_needed);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 1);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);

                /* External thermal spike while verify_process stays 0444 & 1 -> re-enforced to 11200000 */
                CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
                rc = obs_engine_on_event(&eng);
                CHECK(chmod(p_vp, 0644) == 0);
                CHECK(rc == -EACCES);
                CHECK(!h_hook.saw_thermal_zero_write);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
                CHECK(eng.st.ocp_guard_active && !eng.st.session_handled && eng.st.retry_needed);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 1);

                /* Restore ONLY write permission (disk still holds verify_process=1): next event clears 0 & releases guard */
                CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
                memset(&mk_4h, 0, sizeof(mk_4h));
                CHECK(snprintf(mk_4h.root, sizeof(mk_4h.root), "%s", root) < (int)sizeof(mk_4h.root));
                mk_4h.adapter_id = 0x27170098u;
                CHECK(pthread_create(&tid_4h, NULL, mock_kernel_responder, &mk_4h) == 0);
                rc = obs_engine_on_event(&eng);
                __atomic_store_n(&mk_4h.stop, 1, __ATOMIC_RELEASE);
                pthread_join(tid_4h, NULL);
                CHECK(rc == 0);
                CHECK(mk_4h.saw_cmd7 && mk_4h.saw_cmd6);
                CHECK(eng.st.last_action == OBS_ACT_MI_VDM_PROBE_OK);
                CHECK(eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
                CHECK(eng.st.ocp_guard_required_ua == 0);
                CHECK(h_hook.saw_thermal_zero_write);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
                CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);

                obs_engine_destroy(&eng);
                CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
                CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
            }
        } else {
            PERM_TEST_SKIP("p0_06_b1r5_uvdm_vp_clear_fail_retain_guard");
        }

        /*
         * 4i (Codex baseline.6 Final P0):
         * Active 11200000uA OCP guard takeover on late 0x2717 when verify_process node
         * is absent (both verify_process=1 and verify_process=0 writes return -ENOENT)
         * and all UVDM steps return OBS_VDM_OK: MUST NOT exempt dual -ENOENT, MUST
         * perform zero wired_chg_curr=0 writes, return -ENOENT, retain 11200000uA guard
         * (including re-enforcing external spike 15600000 -> 11200000), keep
         * vp_clear_pending==false, ocp_guard_active==true, session_handled==false, and
         * retry_needed==true; recreating verify_process=0 and retrying completes
         * takeover with vp_clear_rc==0 and safely releases the thermal cap back to 0.
         */
        {
            char p_vp[OBS_PATH_MAX];
            CHECK(obs_join_sysroot(p_vp, sizeof(p_vp), root, OBS_PATH_PD_VERIFY_PROC) == 0);

            CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "50\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_ADAPTER_ID, "27170099\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n"
                                    "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);

            test_b1r3_audit_hook_t i_hook;
            memset(&i_hook, 0, sizeof(i_hook));
            i_hook.root = root;
            i_hook.mutate_chmod_mode = -1;
            i_hook.mutate_chmod_mode2 = -1;

            obs_config_t icfg = soc_cfg;
            icfg.post_write_hook_fn = test_b1r3_audit_hook_cb;
            icfg.post_write_hook_user = &i_hook;

            obs_engine_t eng;
            obs_engine_init(&eng, &icfg, NULL);

            /* 65W generic PPS verified=1 (12200000uA), then SOC=71 header-only caps -> 11200000uA */
            CHECK(obs_engine_startup(&eng) == 0);
            CHECK(eng.st.session_handled && eng.st.ocp_guard_active);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
            CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);
            CHECK(obs_engine_on_event(&eng) == -ENODATA);
            CHECK(!eng.st.session_handled && eng.st.retry_needed && eng.st.ocp_guard_active);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            CHECK(!i_hook.saw_thermal_zero_write);

            /* Late 0x2717 + SOC<=70 with verify_process node absent (-ENOENT on read/set/clear) */
            CHECK(write_file_create(root, OBS_PATH_PD_SVID, "2717\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "65\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
            CHECK(unlink(p_vp) == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == -ENOENT);

            mock_kernel_ctx_t mk_4i;
            memset(&mk_4i, 0, sizeof(mk_4i));
            CHECK(snprintf(mk_4i.root, sizeof(mk_4i.root), "%s", root) < (int)sizeof(mk_4i.root));
            mk_4i.adapter_id = 0x27170099u;
            pthread_t tid_4i;
            CHECK(pthread_create(&tid_4i, NULL, mock_kernel_responder, &mk_4i) == 0);
            eng.cfg.sleep_ms_fn = NULL;
            eng.cfg.vdm_poll_interval_ms = 5u;
            eng.cfg.dr_swap_poll_interval_ms = 5u;
            int rc = obs_engine_on_event(&eng);
            __atomic_store_n(&mk_4i.stop, 1, __ATOMIC_RELEASE);
            pthread_join(tid_4i, NULL);
            CHECK(rc == -ENOENT);
            CHECK(mk_4i.saw_cmd7 && mk_4i.saw_cmd6);
            CHECK(!i_hook.saw_thermal_zero_write);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            CHECK(eng.st.ocp_guard_active);
            CHECK(eng.st.ocp_guard_prev_ua == 0);
            CHECK(eng.st.ocp_guard_applied_ua == 11200000);
            CHECK(eng.st.ocp_guard_required_ua == 11200000);
            CHECK(!eng.st.vp_clear_pending);
            CHECK(!eng.st.session_handled && eng.st.retry_needed);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == -ENOENT);

            /* External thermal spike while verify_process remains absent -> re-enforced to 11200000, still -ENOENT */
            CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
            memset(&mk_4i, 0, sizeof(mk_4i));
            CHECK(snprintf(mk_4i.root, sizeof(mk_4i.root), "%s", root) < (int)sizeof(mk_4i.root));
            mk_4i.adapter_id = 0x27170099u;
            CHECK(pthread_create(&tid_4i, NULL, mock_kernel_responder, &mk_4i) == 0);
            rc = obs_engine_on_event(&eng);
            __atomic_store_n(&mk_4i.stop, 1, __ATOMIC_RELEASE);
            pthread_join(tid_4i, NULL);
            CHECK(rc == -ENOENT);
            CHECK(mk_4i.saw_cmd7 && mk_4i.saw_cmd6);
            CHECK(!i_hook.saw_thermal_zero_write);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
            CHECK(eng.st.ocp_guard_active && !eng.st.vp_clear_pending);
            CHECK(!eng.st.session_handled && eng.st.retry_needed);

            /* Recreate verify_process=0 and retry -> vp_clear_rc==0 succeeds, safely releases thermal cap to 0 */
            CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
            memset(&mk_4i, 0, sizeof(mk_4i));
            CHECK(snprintf(mk_4i.root, sizeof(mk_4i.root), "%s", root) < (int)sizeof(mk_4i.root));
            mk_4i.adapter_id = 0x27170099u;
            CHECK(pthread_create(&tid_4i, NULL, mock_kernel_responder, &mk_4i) == 0);
            rc = obs_engine_on_event(&eng);
            __atomic_store_n(&mk_4i.stop, 1, __ATOMIC_RELEASE);
            pthread_join(tid_4i, NULL);
            CHECK(rc == 0);
            CHECK(mk_4i.saw_cmd7 && mk_4i.saw_cmd6);
            CHECK(eng.st.last_action == OBS_ACT_MI_VDM_PROBE_OK);
            CHECK(eng.st.session_handled && !eng.st.retry_needed && !eng.st.ocp_guard_active);
            CHECK(!eng.st.vp_clear_pending);
            CHECK(eng.st.ocp_guard_required_ua == 0);
            CHECK(i_hook.saw_thermal_zero_write);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);

            obs_engine_destroy(&eng);
            CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
            CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
        }

        CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "50\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
    }

    return 0;
}

/*
 * ALL-P0-07 regression: enforce platform minimum OCP FCC deduction (>= 800mA),
 * max FCC bounds ([2000..15600]mA), and threshold invariants at engine entry points.
 */
static int test_p0_07_ocp_config_invariants(const char *base_dir)
{
    char root[OBS_PATH_MAX];
    int64_t v = -1;

    CHECK(snprintf(root, sizeof(root), "%s/p0_07_cfg_inv", base_dir) < (int)sizeof(root));
    CHECK(init_mock_sysfs(root) == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
    CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                            "remote_src_cap(type, vmin, vmax, ioper):\n"
                            "3 3300 21000 3250\n") == 0);

    /* Pure helper enforces platform floor (>= 800mA deduct) and ceiling (<= 15600mA) */
    CHECK(obs_calc_ocp_guarded_fcc_ma(3250u, 0u, 15600u) == 12200u);
    CHECK(obs_calc_ocp_guarded_fcc_ma(3250u, 400u, 0u) == 12200u);
    CHECK(obs_calc_ocp_guarded_fcc_ma(4199u, 0u, 99999u) == 15600u);
    CHECK(obs_calc_ocp_guarded_fcc_ma(3250u, 1000u, 15600u) == 12000u);

    obs_config_t base_cfg;
    obs_config_init_defaults(&base_cfg);
    base_cfg.sysroot = root;
    base_cfg.sleep_ms_fn = noop_sleep_cb;
    CHECK(obs_config_validate(&base_cfg) == 0);
    CHECK(obs_config_validate(NULL) == -EINVAL);

    /* Reject sub-800mA and >max_fcc deduction values */
    const uint32_t bad_deducts[5] = { 0u, 1u, 799u, 15601u, UINT32_MAX };
    for (size_t i = 0u; i < 5u; ++i) {
        obs_config_t c = base_cfg;
        obs_engine_t eng;
        c.div4_ocp_fcc_deduct_ma = bad_deducts[i];
        CHECK(obs_config_validate(&c) == -EINVAL);
        CHECK(obs_engine_init(&eng, &c, NULL) == -EINVAL);
        CHECK(!eng.st.config_valid);
        /* Even if caller ignores obs_engine_init() rc, all entry points fail closed with zero writes */
        CHECK(obs_engine_startup(&eng) == -EINVAL);
        CHECK(obs_engine_on_event(&eng) == -EINVAL);
        CHECK(obs_engine_ensure_fg_auth(&eng) == -EINVAL);
        CHECK(eng.io.write_ops == 0u);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);
    }

    /* Reject invalid max FCC, voltage/power/current thresholds, poll intervals, SOC, and slot */
    {
        obs_config_t c;
        c = base_cfg; c.div4_max_fcc_ma = 0u; CHECK(obs_config_validate(&c) == -EINVAL);
        c = base_cfg; c.div4_max_fcc_ma = 1999u; CHECK(obs_config_validate(&c) == -EINVAL);
        c = base_cfg; c.div4_max_fcc_ma = 15601u; CHECK(obs_config_validate(&c) == -EINVAL);
        c = base_cfg; c.div4_min_volt_mv = 17999u; CHECK(obs_config_validate(&c) == -EINVAL);
        c = base_cfg; c.div4_min_power_w = 44u; CHECK(obs_config_validate(&c) == -EINVAL);
        c = base_cfg; c.div4_ocp_min_curr_ma = 2999u; CHECK(obs_config_validate(&c) == -EINVAL);
        c = base_cfg; c.div4_uncapped_curr_ma = 4199u; CHECK(obs_config_validate(&c) == -EINVAL);
        c = base_cfg; c.div4_ocp_min_curr_ma = 4200u; c.div4_uncapped_curr_ma = 4200u;
        CHECK(obs_config_validate(&c) == -EINVAL);
        c = base_cfg; c.vdm_poll_interval_ms = 0u; CHECK(obs_config_validate(&c) == -EINVAL);
        c = base_cfg; c.dr_swap_poll_interval_ms = 0u; CHECK(obs_config_validate(&c) == -EINVAL);
        c = base_cfg; c.max_unlock_soc_pct = 101u; CHECK(obs_config_validate(&c) == -EINVAL);
        c = base_cfg; c.forced_pd_slot = (int)OBS_MAX_PD_SLOTS; CHECK(obs_config_validate(&c) == -EINVAL);
    }

    /* Runtime tampering of eng.cfg after valid init is still blocked fail-closed */
    {
        obs_engine_t eng;
        CHECK(obs_engine_init(&eng, &base_cfg, NULL) == 0);
        eng.cfg.div4_ocp_fcc_deduct_ma = 200u;
        CHECK(obs_engine_on_event(&eng) == -EINVAL);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);
    }

    /* Stricter valid deduction (1000mA) succeeds and enforces 12000000uA */
    {
        obs_config_t c = base_cfg;
        obs_engine_t eng;
        c.div4_ocp_fcc_deduct_ma = 1000u;
        CHECK(obs_config_validate(&c) == 0);
        CHECK(obs_engine_init(&eng, &c, NULL) == 0);
        CHECK(obs_engine_startup(&eng) == 0);
        CHECK(eng.st.last_action == OBS_ACT_PPS_DIV4_OCP_GUARD);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12000000);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);
        obs_engine_destroy(&eng);
    }

    return 0;
}

static volatile sig_atomic_t g_p1_sigalrm_seen = 0;

static void test_p1_sigalrm_handler(int signo)
{
    (void)signo;
    g_p1_sigalrm_seen = 1;
}

typedef struct {
    int flag;
} test_atomic_stop_t;

static bool test_atomic_stop_cb(void *user)
{
    test_atomic_stop_t *s = (test_atomic_stop_t *)user;
    return s && (__atomic_load_n(&s->flag, __ATOMIC_ACQUIRE) != 0);
}

typedef struct {
    test_atomic_stop_t *stop;
    uint32_t            delay_ms;
} test_delayed_stop_arg_t;

static void *test_delayed_stop_thread(void *arg)
{
    test_delayed_stop_arg_t *a = (test_delayed_stop_arg_t *)arg;
    struct timespec ts;
    ts.tv_sec = (time_t)(a->delay_ms / 1000u);
    ts.tv_nsec = (long)((a->delay_ms % 1000u) * 1000000UL);
    (void)nanosleep(&ts, NULL);
    __atomic_store_n(&a->stop->flag, 1, __ATOMIC_RELEASE);
    return NULL;
}

static uint64_t test_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}

/*
 * baseline P1-01..05 regressions:
 *   P1-01: verify_process / verified write+readback confirmation & cmd=6 timeout fail-closed
 *   P1-02: tri-state current_state & verify_process busy probes (absent / transient / ready)
 *   P1-04: obs_engine_shutdown_handoff() never clears OCP guard under load
 *   P1-05: hard upper bounds, CLOCK_MONOTONIC deadline clamp, immediate EINTR/stop abort
 */
static int test_p1_01_to_05_safety_and_lifecycle(const char *base_dir)
{
    char root[OBS_PATH_MAX];
    char path[OBS_PATH_MAX];
    char sbuf[128];
    int64_t v = -1;

    CHECK(snprintf(root, sizeof(root), "%s/p1_safety", base_dir) < (int)sizeof(root));
    CHECK(init_mock_sysfs(root) == 0);

    obs_config_t base_cfg;
    obs_config_init_defaults(&base_cfg);
    base_cfg.sysroot = root;
    base_cfg.sleep_ms_fn = noop_sleep_cb;
    base_cfg.vdm_poll_interval_ms = 5u;
    base_cfg.dr_swap_poll_interval_ms = 5u;

    /* P1-01a: verify_process=0444 (-EACCES) before UVDM MUST abort immediately with zero UVDM writes */
    if (geteuid() != 0) {
        PERM_TEST_RECORD("p1_01_vp_set_0444_abort_before_uvdm");
        CHECK(write_file_create(root, OBS_PATH_FG_AUTHENTIC, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_SVID, "2717\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(obs_join_sysroot(path, sizeof(path), root, OBS_PATH_PD_VERIFY_PROC) == 0);
        CHECK(chmod(path, 0444) == 0);

        obs_engine_t eng;
        CHECK(obs_engine_init(&eng, &base_cfg, NULL) == 0);
        int rc = obs_engine_on_event(&eng);
        CHECK(chmod(path, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(!eng.st.session_handled && eng.st.retry_needed);
        CHECK(eng.st.mi_vdm_probe_ok_count == 0u && eng.st.mi_vdm_fail_count == 1u);
        CHECK(eng.st.last_action == OBS_ACT_MI_VDM_FAILED);
        CHECK(obs_sysfs_read_str(root, OBS_PATH_PD_VDM_CMD, sbuf, sizeof(sbuf), NULL) == 0 &&
              strcmp(sbuf, "9,Null") == 0);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);
    } else {
        PERM_TEST_SKIP("p1_01_vp_set_0444_abort_before_uvdm");
    }

    /* P1-01b: Generic 100W DIV_4 & 65W OCP DIV_4 verify_process=0 readback bounce MUST fail closed */
    {
        CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n3 3300 21000 5000\n") == 0);
        test_b1r3_audit_hook_t hk;
        memset(&hk, 0, sizeof(hk));
        hk.root = root;
        hk.watch_rel = OBS_PATH_PD_VERIFY_PROC;
        hk.watch_val = 0;
        hk.mutate_rel = OBS_PATH_PD_VERIFY_PROC;
        hk.mutate_content = "1\n";
        hk.mutate_chmod_mode = -1;
        hk.mutate_chmod_mode2 = -1;

        obs_config_t c = base_cfg;
        c.post_write_hook_fn = test_b1r3_audit_hook_cb;
        c.post_write_hook_user = &hk;
        obs_engine_t eng;
        CHECK(obs_engine_init(&eng, &c, NULL) == 0);
        CHECK(obs_engine_on_event(&eng) == -EIO);
        CHECK(!eng.st.session_handled && eng.st.retry_needed);
        CHECK(eng.st.pps_div4_full_count == 0u);
        CHECK(!hk.saw_verified_nonzero);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);

        /* Same bounce on verified=1 readback on 100W DIV_4 -> MUST NOT count success */
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        memset(&hk, 0, sizeof(hk));
        hk.root = root;
        hk.watch_rel = OBS_PATH_PD_VERIFIED;
        hk.watch_val = 1;
        hk.mutate_rel = OBS_PATH_PD_VERIFIED;
        hk.mutate_content = "0\n";
        hk.mutate_chmod_mode = -1;
        hk.mutate_chmod_mode2 = -1;
        CHECK(obs_engine_init(&eng, &c, NULL) == 0);
        CHECK(obs_engine_on_event(&eng) == -EIO);
        CHECK(!eng.st.session_handled && eng.st.retry_needed);
        CHECK(eng.st.pps_div4_full_count == 0u);
        obs_engine_destroy(&eng);
    }

    /* P1-01c: 65W OCP DIV_4 verified=1 write succeeds but readback unreadable (0000) -> retain OCP guard! */
    if (geteuid() != 0) {
        PERM_TEST_RECORD("p1_01_div4_verified_readback_0000_retain_guard");
        CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n3 3300 21000 3250\n") == 0);
        test_b1r3_audit_hook_t hk;
        memset(&hk, 0, sizeof(hk));
        hk.root = root;
        hk.watch_rel = OBS_PATH_PD_VERIFIED;
        hk.watch_val = 1;
        hk.mutate_rel = OBS_PATH_PD_VERIFIED;
        hk.mutate_chmod_mode = 0000;
        hk.mutate_chmod_mode2 = -1;
        hk.oneshot = true;

        obs_config_t c = base_cfg;
        c.post_write_hook_fn = test_b1r3_audit_hook_cb;
        c.post_write_hook_user = &hk;
        obs_engine_t eng;
        CHECK(obs_engine_init(&eng, &c, NULL) == 0);
        int rc = obs_engine_on_event(&eng);
        CHECK(obs_join_sysroot(path, sizeof(path), root, OBS_PATH_PD_VERIFIED) == 0);
        CHECK(chmod(path, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(!eng.st.session_handled && eng.st.retry_needed);
        CHECK(eng.st.pps_div4_ocp_guarded_count == 0u);
        CHECK(eng.st.ocp_guard_active);
        CHECK(!hk.saw_thermal_zero_write);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
        obs_engine_destroy(&eng);
    } else {
        PERM_TEST_SKIP("p1_01_div4_verified_readback_0000_retain_guard");
    }

    /* P1-01d: Default 0x2717 handshake cmd=6 timeout -> fail closed (-ETIMEDOUT), zero success count */
    {
        mock_kernel_ctx_t mk;
        memset(&mk, 0, sizeof(mk));
        CHECK(snprintf(mk.root, sizeof(mk.root), "%s/p1_01_cmd6_to", base_dir) < (int)sizeof(mk.root));
        CHECK(init_mock_sysfs(mk.root) == 0);
        mk.adapter_id = 0x271700A1u;
        mk.timeout_cmd6 = true;
        CHECK(write_file_create(mk.root, OBS_PATH_FG_AUTHENTIC, "1\n") == 0);
        CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
        CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
        CHECK(write_file_create(mk.root, OBS_PATH_PD_SVID, "2717\n") == 0);
        CHECK(write_file_create(mk.root, OBS_PATH_PD_ADAPTER_ID, "271700A1\n") == 0);
        CHECK(write_file_create(mk.root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
        CHECK(write_file_create(mk.root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);

        pthread_t tid;
        CHECK(pthread_create(&tid, NULL, mock_kernel_responder, &mk) == 0);
        obs_config_t c = base_cfg;
        c.sysroot = mk.root;
        c.sleep_ms_fn = NULL;
        obs_engine_t eng;
        CHECK(obs_engine_init(&eng, &c, NULL) == 0);
        int rc = obs_engine_on_event(&eng);
        __atomic_store_n(&mk.stop, 1, __ATOMIC_RELEASE);
        pthread_join(tid, NULL);
        CHECK(rc == -ETIMEDOUT);
        CHECK(mk.saw_cmd7 && mk.saw_cmd6);
        CHECK(!eng.st.session_handled && eng.st.retry_needed);
        CHECK(eng.st.mi_vdm_probe_ok_count == 0u && eng.st.mi_vdm_fail_count == 1u);
        CHECK(eng.st.last_action == OBS_ACT_MI_VDM_FAILED);
        CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        CHECK(obs_sysfs_read_i64(mk.root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);
    }

    /* P1-02a: current_state=0000 (-EACCES) MUST defer without initiating UVDM handshake */
    if (geteuid() != 0) {
        PERM_TEST_RECORD("p1_02_current_state_0000_defer_no_vdm");
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_SVID, "2717\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
        CHECK(obs_join_sysroot(path, sizeof(path), root, OBS_PATH_PD_CURRENT_STATE) == 0);
        CHECK(chmod(path, 0000) == 0);

        obs_engine_t eng;
        CHECK(obs_engine_init(&eng, &base_cfg, NULL) == 0);
        int rc = obs_engine_on_event(&eng);
        CHECK(chmod(path, 0644) == 0);
        CHECK(rc == -EACCES);
        CHECK(eng.st.last_action == OBS_ACT_BUSY_DEFER);
        CHECK(!eng.st.session_handled && eng.st.retry_needed);
        CHECK(obs_sysfs_read_str(root, OBS_PATH_PD_VDM_CMD, sbuf, sizeof(sbuf), NULL) == 0 &&
              strcmp(sbuf, "9,Null") == 0);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);
    } else {
        PERM_TEST_SKIP("p1_02_current_state_0000_defer_no_vdm");
    }

    /* P1-02b: current_state absent (-ENOENT) explicitly treated as OBS_PROBE_ABSENT -> succeeds */
    {
        mock_kernel_ctx_t mk;
        memset(&mk, 0, sizeof(mk));
        CHECK(snprintf(mk.root, sizeof(mk.root), "%s/p1_02_cs_absent", base_dir) < (int)sizeof(mk.root));
        CHECK(init_mock_sysfs(mk.root) == 0);
        mk.adapter_id = 0x271700A2u;
        CHECK(write_file_create(mk.root, OBS_PATH_FG_AUTHENTIC, "1\n") == 0);
        CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
        CHECK(write_file_create(mk.root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
        CHECK(write_file_create(mk.root, OBS_PATH_PD_SVID, "2717\n") == 0);
        CHECK(write_file_create(mk.root, OBS_PATH_PD_ADAPTER_ID, "271700A2\n") == 0);
        CHECK(write_file_create(mk.root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
        CHECK(obs_join_sysroot(path, sizeof(path), mk.root, OBS_PATH_PD_CURRENT_STATE) == 0);
        CHECK(unlink(path) == 0);

        pthread_t tid;
        CHECK(pthread_create(&tid, NULL, mock_kernel_responder, &mk) == 0);
        obs_config_t c = base_cfg;
        c.sysroot = mk.root;
        c.sleep_ms_fn = NULL;
        obs_engine_t eng;
        CHECK(obs_engine_init(&eng, &c, NULL) == 0);
        int rc = obs_engine_on_event(&eng);
        __atomic_store_n(&mk.stop, 1, __ATOMIC_RELEASE);
        pthread_join(tid, NULL);
        CHECK(rc == 0);
        CHECK(eng.st.last_action == OBS_ACT_MI_VDM_PROBE_OK);
        CHECK(eng.st.mi_vdm_probe_ok_count == 1u);
        obs_engine_destroy(&eng);
    }

    /* P1-02c: verify_process=0000 (-EACCES) on both 0x2717 and generic PPS -> BUSY_DEFER, zero unlock */
    if (geteuid() != 0) {
        PERM_TEST_RECORD("p1_02_verify_process_0000_defer_both_paths");
        CHECK(obs_join_sysroot(path, sizeof(path), root, OBS_PATH_PD_VERIFY_PROC) == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n3 3300 21000 5000\n") == 0);
        CHECK(chmod(path, 0000) == 0);

        obs_engine_t eng;
        /* 0x2717 path */
        CHECK(write_file_create(root, OBS_PATH_PD_SVID, "2717\n") == 0);
        CHECK(obs_engine_init(&eng, &base_cfg, NULL) == 0);
        CHECK(obs_engine_on_event(&eng) == -EACCES);
        CHECK(eng.st.last_action == OBS_ACT_BUSY_DEFER && eng.st.retry_needed && !eng.st.session_handled);
        obs_engine_destroy(&eng);

        /* Generic PPS path */
        CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
        CHECK(obs_engine_init(&eng, &base_cfg, NULL) == 0);
        CHECK(obs_engine_on_event(&eng) == -EACCES);
        CHECK(eng.st.last_action == OBS_ACT_BUSY_DEFER && eng.st.retry_needed && !eng.st.session_handled);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);
        CHECK(chmod(path, 0644) == 0);
    } else {
        PERM_TEST_SKIP("p1_02_verify_process_0000_defer_both_paths");
    }

    /* P1-04: obs_engine_shutdown_handoff() safety matrix (never clear OCP guard under load) */
    {
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n3 3300 21000 3250\n") == 0);
        test_b1r3_audit_hook_t hk;
        memset(&hk, 0, sizeof(hk));
        hk.root = root;
        hk.mutate_chmod_mode = -1;
        hk.mutate_chmod_mode2 = -1;
        obs_config_t c = base_cfg;
        c.post_write_hook_fn = test_b1r3_audit_hook_cb;
        c.post_write_hook_user = &hk;

        obs_engine_t eng;
        CHECK(obs_engine_init(&eng, &c, NULL) == 0);
        CHECK(obs_engine_startup(&eng) == 0);
        CHECK(eng.st.ocp_guard_active && eng.st.ocp_guard_required_ua == 12200000);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);

        /* 4a: Under load + external spike 15600000 -> handoff re-clamps to 12200000, ZERO 0 writes */
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
        CHECK(obs_engine_shutdown_handoff(&eng) == 0);
        CHECK(!hk.saw_thermal_zero_write);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.shutdown_handoff_count == 1u && eng.st.shutdown_guard_retained_count == 1u);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);

        /* 4b & 4c: Under load + 0444 spiked thermal -> demotes verified=0 if writable; retains if both 0444 */
        if (geteuid() != 0) {
            char p_th[OBS_PATH_MAX], p_ver[OBS_PATH_MAX];
            CHECK(obs_join_sysroot(p_th, sizeof(p_th), root, OBS_PATH_THERMAL_WIRED_UA) == 0);
            CHECK(obs_join_sysroot(p_ver, sizeof(p_ver), root, OBS_PATH_PD_VERIFIED) == 0);

            PERM_TEST_RECORD("p1_04_handoff_both_0444_retain_guard");
            CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "15600000\n") == 0);
            CHECK(chmod(p_th, 0444) == 0);
            CHECK(chmod(p_ver, 0444) == 0);
            int hrc = obs_engine_shutdown_handoff(&eng);
            CHECK(chmod(p_ver, 0644) == 0);
            CHECK(hrc == -EACCES);
            CHECK(!hk.saw_thermal_zero_write);
            CHECK(eng.st.ocp_guard_active);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 1);

            PERM_TEST_RECORD("p1_04_handoff_thermal_0444_demote_verified_0");
            hrc = obs_engine_shutdown_handoff(&eng);
            CHECK(chmod(p_th, 0644) == 0);
            CHECK(hrc == -EACCES);
            CHECK(!hk.saw_thermal_zero_write);
            CHECK(eng.st.ocp_guard_active);
            CHECK(eng.st.last_shutdown_demote_confirmed);
            CHECK(eng.st.last_shutdown_reason == OBS_SHUTDOWN_RETAINED_ENFORCE_FAILED);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFIED, &v, NULL) == 0 && v == 0);
        } else {
            PERM_TEST_SKIP("p1_04_handoff_both_0444_retain_guard");
            PERM_TEST_SKIP("p1_04_handoff_thermal_0444_demote_verified_0");
        }

        /* 4d-1 (B1): Even with verified==0, still online + DIV_4 caps + retry_needed -> re-clamp & retain (zero 0 writes!) */
        CHECK(obs_engine_shutdown_handoff(&eng) == 0);
        CHECK(eng.st.ocp_guard_active);
        CHECK(!hk.saw_thermal_zero_write);
        CHECK(eng.st.last_shutdown_reason == OBS_SHUTDOWN_RETAINED_RETRY_PENDING);
        CHECK(!eng.st.last_shutdown_demote_confirmed);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);

        /* 4d-2 (B1): Confirmed physical unplug (OBS_WIRED_OFFLINE) cleanly releases guard to 0 */
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_USB_ONLINE, "0\n") == 0);
        CHECK(obs_engine_shutdown_handoff(&eng) == 0);
        CHECK(!eng.st.ocp_guard_active);
        CHECK(hk.saw_thermal_zero_write);
        CHECK(eng.st.last_shutdown_reason == OBS_SHUTDOWN_RELEASED_OFFLINE);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);
    }

    /*
     * B1 (P1-04 + ALL-P0-06): Missing/header-only caps_info or unknown online state with
     * pre-existing verified==0 conservative guard MUST retain 11200000uA on shutdown handoff
     * with ZERO wired_chg_curr=0 writes, releasing only on confirmed offline or complete
     * non-DIV_4 caps with zero pending retry/vp_clear and full demote readback confirmation.
     */
    {
        CHECK(write_file_create(root, OBS_PATH_FG_AUTHENTIC, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_USB_ONLINE, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "71\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n") == 0);

        test_b1r3_audit_hook_t b1_hk;
        memset(&b1_hk, 0, sizeof(b1_hk));
        b1_hk.root = root;
        b1_hk.mutate_chmod_mode = -1;
        b1_hk.mutate_chmod_mode2 = -1;

        obs_config_t b1_cfg = base_cfg;
        b1_cfg.max_unlock_soc_pct = 70u;
        b1_cfg.post_write_hook_fn = test_b1r3_audit_hook_cb;
        b1_cfg.post_write_hook_user = &b1_hk;

        obs_engine_t eng;
        CHECK(obs_engine_init(&eng, &b1_cfg, NULL) == 0);
        CHECK(obs_engine_startup(&eng) == -ENODATA);
        CHECK(eng.st.ocp_guard_active && eng.st.ocp_guard_prev_ua == 0);
        CHECK(eng.st.ocp_guard_applied_ua == 11200000);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
        CHECK(!b1_hk.saw_thermal_zero_write);

        /* Immediate shutdown handoff under header-only caps + verified==0 -> MUST keep 11200000, zero 0-writes */
        CHECK(obs_engine_shutdown_handoff(&eng) == 0);
        CHECK(!b1_hk.saw_thermal_zero_write);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.shutdown_guard_retained_count == 1u);
        CHECK(eng.st.last_shutdown_reason == OBS_SHUTDOWN_RETAINED_MISSING_CAPS);
        CHECK(!eng.st.last_shutdown_demote_confirmed);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);

        /* Unknown online state (adapter_online=0000, usb/online=0) with verified==0 -> MUST keep 11200000 */
        if (geteuid() != 0) {
            PERM_TEST_RECORD("b1_handoff_online_unknown_retain_guard");
            char p_sub_on[OBS_PATH_MAX];
            CHECK(obs_join_sysroot(p_sub_on, sizeof(p_sub_on), root, OBS_PATH_SUBPMIC_ONLINE) == 0);
            /* Even if valid non-DIV_4 caps appear, unknown online state MUST forbid release */
            CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                    "remote_src_cap(type, vmin, vmax, ioper):\n"
                                    "0 5000 5000 3000\n3 3300 11000 5000\n") == 0);
            eng.st.retry_needed = false;
            CHECK(chmod(p_sub_on, 0000) == 0);
            int hrc = obs_engine_shutdown_handoff(&eng);
            CHECK(chmod(p_sub_on, 0644) == 0);
            CHECK(hrc == 0);
            CHECK(!b1_hk.saw_thermal_zero_write);
            CHECK(eng.st.ocp_guard_active);
            CHECK(eng.st.last_shutdown_reason == OBS_SHUTDOWN_RETAINED_ONLINE_UNKNOWN);
            CHECK(!eng.st.last_shutdown_demote_confirmed);
            CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 11200000);
        } else {
            PERM_TEST_SKIP("b1_handoff_online_unknown_retain_guard");
        }

        /* Confirmed online + complete non-DIV_4 caps + no pending retry + verified==0 -> confirmed release to 0 */
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "0 5000 5000 3000\n3 3300 11000 5000\n") == 0);
        eng.st.retry_needed = false;
        CHECK(obs_engine_shutdown_handoff(&eng) == 0);
        CHECK(!eng.st.ocp_guard_active);
        CHECK(b1_hk.saw_thermal_zero_write);
        CHECK(eng.st.last_shutdown_demote_confirmed);
        CHECK(eng.st.last_shutdown_reason == OBS_SHUTDOWN_RELEASED_CONFIRMED_NON_DIV4);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);
        CHECK(write_file_create(root, OBS_PATH_BATT_CAPACITY, "50\n") == 0);
    }

    /*
     * B2 (P1-01 + P1-04): try_demote_to_conservative_non_div4() MUST verify verify_process=0
     * write+readback AND release_ocp_thermal_guard() result; any failure MUST return false
     * and retain conservative OCP protection (zero false-positive release or true return).
     */
    if (geteuid() != 0) {
        PERM_TEST_RECORD("b2_try_demote_vp_0444_and_release_fail_retain_guard");
        char p_vp[OBS_PATH_MAX], p_th[OBS_PATH_MAX];
        CHECK(obs_join_sysroot(p_vp, sizeof(p_vp), root, OBS_PATH_PD_VERIFY_PROC) == 0);
        CHECK(obs_join_sysroot(p_th, sizeof(p_th), root, OBS_PATH_THERMAL_WIRED_UA) == 0);

        /* B2a: verify_process=0444 fails demote -> MUST NOT release active guard to 0 */
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_SVID, "0000\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_TCPC_CAPS_INFO,
                                "remote_src_cap(type, vmin, vmax, ioper):\n"
                                "0 5000 5000 3000\n3 3300 21000 3250\n") == 0);

        test_b1r3_audit_hook_t b2_hk;
        memset(&b2_hk, 0, sizeof(b2_hk));
        b2_hk.root = root;
        b2_hk.watch_rel = OBS_PATH_THERMAL_WIRED_UA;
        b2_hk.watch_val = 12200000;
        b2_hk.mutate_rel = OBS_PATH_THERMAL_WIRED_UA;
        b2_hk.mutate_content = "15600000\n";
        b2_hk.mutate_chmod_mode = -1;
        b2_hk.mutate_chmod_mode2 = -1;
        b2_hk.oneshot = true;

        obs_config_t b2_cfg = base_cfg;
        b2_cfg.post_write_hook_fn = test_b1r3_audit_hook_cb;
        b2_cfg.post_write_hook_user = &b2_hk;

        obs_engine_t eng;
        CHECK(obs_engine_init(&eng, &b2_cfg, NULL) == 0);
        /* Lock verify_process=0444 so try_demote fails verify_process=0 write+readback */
        CHECK(chmod(p_vp, 0444) == 0);
        int rc = obs_engine_on_event(&eng);
        CHECK(chmod(p_vp, 0644) == 0);
        CHECK(rc == -EIO);
        CHECK(!b2_hk.saw_thermal_zero_write);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        CHECK(eng.st.retry_needed && !eng.st.session_handled);
        CHECK(eng.st.last_action != OBS_ACT_PPS_DIV2_UNBLOCK);
        /* Because try_demote retained guard & re-enforced, thermal was re-clamped to 12200000 */
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
        obs_engine_destroy(&eng);

        /* B2b: verify_process=0 readback bounce -> MUST return false and retain guard (zero 0-writes) */
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        memset(&b2_hk, 0, sizeof(b2_hk));
        b2_hk.root = root;
        b2_hk.watch_rel = OBS_PATH_THERMAL_WIRED_UA;
        b2_hk.watch_val = 12200000;
        b2_hk.mutate_rel = OBS_PATH_THERMAL_WIRED_UA;
        b2_hk.mutate_content = "15600000\n";
        b2_hk.mutate_chmod_mode = -1;
        b2_hk.oneshot = true;
        b2_hk.watch_rel2 = OBS_PATH_PD_VERIFY_PROC;
        b2_hk.watch_val2 = 0;
        b2_hk.mutate_rel2 = OBS_PATH_PD_VERIFY_PROC;
        b2_hk.mutate_content2 = "1\n";
        b2_hk.mutate_chmod_mode2 = -1;
        b2_hk.oneshot2 = true;

        CHECK(obs_engine_init(&eng, &b2_cfg, NULL) == 0);
        rc = obs_engine_on_event(&eng);
        CHECK(rc == -EIO);
        CHECK(!b2_hk.saw_thermal_zero_write);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        CHECK(eng.st.retry_needed && !eng.st.session_handled);
        CHECK(eng.st.last_action != OBS_ACT_PPS_DIV2_UNBLOCK);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_THERMAL_WIRED_UA, &v, NULL) == 0 && v == 12200000);
        obs_engine_destroy(&eng);

        /* B2c: release_ocp_thermal_guard fails (thermal 0444) -> try_demote returns false & keeps required_ua */
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_THERMAL_WIRED_UA, "0\n") == 0);
        memset(&b2_hk, 0, sizeof(b2_hk));
        b2_hk.root = root;
        b2_hk.watch_rel = OBS_PATH_THERMAL_WIRED_UA;
        b2_hk.watch_val = 12200000;
        b2_hk.mutate_rel = OBS_PATH_THERMAL_WIRED_UA;
        b2_hk.mutate_content = "15600000\n";
        b2_hk.mutate_chmod_mode = 0444;
        b2_hk.mutate_chmod_mode2 = -1;
        b2_hk.oneshot = true;

        CHECK(obs_engine_init(&eng, &b2_cfg, NULL) == 0);
        rc = obs_engine_on_event(&eng);
        CHECK(chmod(p_th, 0644) == 0);
        CHECK(rc == -EIO);
        CHECK(!b2_hk.saw_thermal_zero_write);
        CHECK(eng.st.ocp_guard_active);
        CHECK(eng.st.ocp_guard_required_ua == 12200000);
        CHECK(eng.st.retry_needed && !eng.st.session_handled);
        CHECK(eng.st.last_action != OBS_ACT_PPS_DIV2_UNBLOCK);
        obs_engine_destroy(&eng);
    } else {
        PERM_TEST_SKIP("b2_try_demote_vp_0444_and_release_fail_retain_guard");
    }

    /*
     * B3 (P1-03): Real I/O / format errors on online probe or USB type probe MUST return
     * negative errno even with no active OCP guard, while normal offline / non-PD / readable
     * Unknown keep returning 0.
     */
    {
        CHECK(write_file_create(root, OBS_PATH_FG_AUTHENTIC, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_USB_ONLINE, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "DCP\n") == 0);

        obs_engine_t eng;
        /* Normal offline -> 0 */
        CHECK(obs_engine_init(&eng, &base_cfg, NULL) == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(!eng.st.retry_needed);
        obs_engine_destroy(&eng);

        /* Normal online non-PD (DCP) -> 0 */
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
        CHECK(obs_engine_init(&eng, &base_cfg, NULL) == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(!eng.st.retry_needed);
        obs_engine_destroy(&eng);

        /* Normal online readable "Unknown" -> 0 */
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "Unknown\n") == 0);
        CHECK(obs_engine_init(&eng, &base_cfg, NULL) == 0);
        CHECK(obs_engine_on_event(&eng) == 0);
        CHECK(!eng.st.retry_needed);
        obs_engine_destroy(&eng);

        /* Oversize USB type with no active guard -> -E2BIG (never silently 0) */
        {
            char big[160];
            memset(big, 'Z', sizeof(big) - 1u);
            big[sizeof(big) - 1u] = '\0';
            CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, big) == 0);
            CHECK(obs_engine_init(&eng, &base_cfg, NULL) == 0);
            CHECK(obs_engine_on_event(&eng) == -E2BIG);
            CHECK(eng.st.retry_needed);
            obs_engine_destroy(&eng);
            CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
        }

        /* Unreadable online node (0000) with no active guard -> -EACCES (never silently 0) */
        if (geteuid() != 0) {
            PERM_TEST_RECORD("b3_online_0000_no_guard_returns_eacces");
            char p_sub_on[OBS_PATH_MAX];
            CHECK(obs_join_sysroot(p_sub_on, sizeof(p_sub_on), root, OBS_PATH_SUBPMIC_ONLINE) == 0);
            CHECK(write_file_create(root, OBS_PATH_USB_ONLINE, "0\n") == 0);
            CHECK(chmod(p_sub_on, 0000) == 0);
            CHECK(obs_engine_init(&eng, &base_cfg, NULL) == 0);
            int rc = obs_engine_on_event(&eng);
            CHECK(chmod(p_sub_on, 0644) == 0);
            CHECK(rc == -EACCES);
            CHECK(eng.st.last_wired_state == OBS_WIRED_UNKNOWN);
            CHECK(eng.st.retry_needed);
            obs_engine_destroy(&eng);
        } else {
            PERM_TEST_SKIP("b3_online_0000_no_guard_returns_eacces");
        }
    }

    /* P1-05: Hard upper bounds, monotonic deadline, stop-flag immediate exit & real SIGALRM EINTR */
    {
        obs_config_t c = base_cfg;
        c.debounce_ms = OBS_MAX_DEBOUNCE_MS;
        c.fg_digest_wait_ms = OBS_MAX_FG_DIGEST_WAIT_MS;
        c.vdm_poll_interval_ms = OBS_MAX_VDM_POLL_MS;
        c.dr_swap_poll_interval_ms = OBS_MAX_DR_SWAP_POLL_MS;
        CHECK(obs_config_validate(&c) == 0);

        c = base_cfg; c.debounce_ms = OBS_MAX_DEBOUNCE_MS + 1u;
        CHECK(obs_config_validate(&c) == -EINVAL);
        c = base_cfg; c.fg_digest_wait_ms = OBS_MAX_FG_DIGEST_WAIT_MS + 1u;
        CHECK(obs_config_validate(&c) == -EINVAL);
        c = base_cfg; c.vdm_poll_interval_ms = OBS_MAX_VDM_POLL_MS + 1u;
        CHECK(obs_config_validate(&c) == -EINVAL);
        c = base_cfg; c.dr_swap_poll_interval_ms = OBS_MAX_DR_SWAP_POLL_MS + 1u;
        CHECK(obs_config_validate(&c) == -EINVAL);

        /* Stop flag interrupts active 1500ms VDM cmd=4 wait promptly (< 500ms) */
        CHECK(write_file_create(root, OBS_PATH_FG_AUTHENTIC, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_ONLINE, "1\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_SUBPMIC_REAL_TYPE, "PD_PPS\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_SVID, "2717\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_CURRENT_STATE, "SNK_Ready\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VDM_CMD, "9,Null\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFY_PROC, "0\n") == 0);
        CHECK(write_file_create(root, OBS_PATH_PD_VERIFIED, "0\n") == 0);

        test_atomic_stop_t stop_st;
        __atomic_store_n(&stop_st.flag, 0, __ATOMIC_RELEASE);
        test_delayed_stop_arg_t darg = { &stop_st, 35u };
        obs_config_t scfg = base_cfg;
        scfg.sleep_ms_fn = NULL;
        scfg.vdm_poll_interval_ms = 50u;
        scfg.should_stop_fn = test_atomic_stop_cb;
        scfg.should_stop_user = &stop_st;

        obs_engine_t eng;
        CHECK(obs_engine_init(&eng, &scfg, NULL) == 0);
        pthread_t stid;
        CHECK(pthread_create(&stid, NULL, test_delayed_stop_thread, &darg) == 0);
        uint64_t t0 = test_monotonic_ms();
        int rc = obs_engine_on_event(&eng);
        uint64_t dt = test_monotonic_ms() - t0;
        pthread_join(stid, NULL);
        CHECK(rc == -EINTR);
        CHECK(dt < 500ULL);
        CHECK(!eng.st.session_handled && eng.st.retry_needed);
        CHECK(eng.st.mi_vdm_probe_ok_count == 0u);
        CHECK(obs_sysfs_read_i64(root, OBS_PATH_PD_VERIFY_PROC, &v, NULL) == 0 && v == 0);
        obs_engine_destroy(&eng);

        /* Real SIGALRM EINTR interrupts default_sleep_until_ms (2000ms FG wait -> exits < 500ms) */
        CHECK(write_file_create(root, OBS_PATH_FG_AUTHENTIC, "0\n") == 0);
        obs_keyset_t ks;
        obs_keyset_zero(&ks);
        memset(ks.fg_keys[0], 0x22, OBS_SHA256_DIGEST_SIZE);
        ks.fg_key_valid[0] = true;
        ks.fg_key_count = 1u;

        obs_config_t ecfg = base_cfg;
        ecfg.sleep_ms_fn = NULL;
        ecfg.fg_mode = OBS_FG_MODE_STRICT_HMAC;
        ecfg.fg_digest_wait_ms = 2000u;
        CHECK(obs_engine_init(&eng, &ecfg, &ks) == 0);

        g_p1_sigalrm_seen = 0;
        struct sigaction new_sa, old_sa;
        memset(&new_sa, 0, sizeof(new_sa));
        new_sa.sa_handler = test_p1_sigalrm_handler;
        sigemptyset(&new_sa.sa_mask);
        new_sa.sa_flags = 0;
        CHECK(sigaction(SIGALRM, &new_sa, &old_sa) == 0);
        struct itimerval itv;
        memset(&itv, 0, sizeof(itv));
        itv.it_value.tv_usec = 30000; /* 30ms */
        CHECK(setitimer(ITIMER_REAL, &itv, NULL) == 0);

        t0 = test_monotonic_ms();
        rc = obs_engine_ensure_fg_auth(&eng);
        dt = test_monotonic_ms() - t0;

        memset(&itv, 0, sizeof(itv));
        (void)setitimer(ITIMER_REAL, &itv, NULL);
        (void)sigaction(SIGALRM, &old_sa, NULL);
        CHECK(g_p1_sigalrm_seen == 1);
        CHECK(rc == -EINTR);
        CHECK(dt < 500ULL);
        obs_engine_destroy(&eng);
    }

    return 0;
}

int main(int argc, char **argv)
{
    const char *base_dir = (argc > 1 && argv[1][0] != '\0') ? argv[1] : ".build_tmp/ut_fs";
    printf("[ENV] uid=%u euid=%u non_root=%d\n",
           (unsigned)getuid(), (unsigned)geteuid(), (geteuid() != 0) ? 1 : 0);
    if (geteuid() == 0 && getenv("OBS_ALLOW_ROOT_SKIP") == NULL) {
        fprintf(stderr, "FAIL: non-root euid required so chmod permission fault tests are never skipped\n");
        return 1;
    }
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
    if (test_p0_05_transient_read_and_release_guard(base_dir) != 0) {
        return 1;
    }
    if (test_p0_06_div4_apply_restart_and_post_commit_verify(base_dir) != 0) {
        return 1;
    }
    if (test_p0_07_ocp_config_invariants(base_dir) != 0) {
        return 1;
    }
    if (test_p1_01_to_05_safety_and_lifecycle(base_dir) != 0) {
        return 1;
    }

    if (geteuid() != 0) {
        CHECK(g_perm_tests_skipped == 0 && g_perm_tests_executed == 30);
    }

    printf("OBS_UNIT_SUITE_PASS checks=%d uid=%u euid=%u perm_executed=%d perm_skipped=%d\n",
           g_checks_passed, (unsigned)getuid(), (unsigned)geteuid(),
           g_perm_tests_executed, g_perm_tests_skipped);
    return 0;
}
