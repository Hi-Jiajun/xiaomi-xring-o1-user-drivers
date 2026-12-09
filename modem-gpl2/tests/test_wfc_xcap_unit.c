/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * test_wfc_xcap_unit.c - Comprehensive L1 unit, golden-vector, TSan concurrency,
 * and 20,000-round deterministic fuzz suite for Station U-4c (XCAP + VoWiFi).
 *
 * Executed under 6 modes (normal, asan_ubsan_lsan, tsan x5, fortify3_clang,
 * fortify3_gcc, makefile_host) with -ftrivial-auto-var-init=pattern.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "mipc_proto.h"
#include "modem_common.h"
#include "vowifi_proto.h"
#include "xcap_proto.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FUZZ_ROUNDS 20000u

static unsigned long g_checks = 0ul;
static unsigned long g_fails = 0ul;

#define CHK(cond) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

static void to_hex(const uint8_t *in, size_t n, char *out)
{
    static const char kH[17] = "0123456789abcdef";
    for (size_t i = 0u; i < n; i++) {
        out[i * 2u]      = kH[(in[i] >> 4) & 0xFu];
        out[i * 2u + 1u] = kH[in[i] & 0xFu];
    }
    out[n * 2u] = '\0';
}

/* Deterministic SplitMix64 PRNG for reproducible 20,000-round fuzzing */
static uint64_t sm64_next(uint64_t *st)
{
    uint64_t z = (*st += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void make_valid_sa(wfc_xfrm_sa_desc_t *sa)
{
    memset(sa, 0, sizeof(*sa));
    sa->outer_family = WFC_AF_IPV4;
    sa->inner_family = WFC_AF_IPV6;
    sa->local_outer_ip[0] = 192u; sa->local_outer_ip[2] = 2u; sa->local_outer_ip[3] = 10u;
    sa->remote_outer_ip[0] = 198u; sa->remote_outer_ip[1] = 51u;
    sa->remote_outer_ip[2] = 100u; sa->remote_outer_ip[3] = 1u;
    sa->inner_ue_ip[0] = 0x20u; sa->inner_ue_ip[1] = 0x01u;
    sa->inner_ue_ip[2] = 0x0Du; sa->inner_ue_ip[3] = 0xB8u;
    sa->inner_ue_ip[15] = 0x01u;
    sa->inner_prefix_len = 64u;
    sa->spi_in = 0x10203040u;
    sa->spi_out = 0x50607080u;
    sa->reqid = 7u;
    sa->enc_alg = WFC_ENC_AES_GCM_16;
    sa->integ_alg = WFC_INTEG_NONE_AEAD;
    sa->dh_group = WFC_DH_ECP256;
    sa->enc_key_bits = 256u;
    sa->natt_enabled = true;
    sa->natt_sport = 4500u;
    sa->natt_dport = 4500u;
    sa->soft_lifetime_sec = 3600u;
    sa->hard_lifetime_sec = 7200u;
    sa->mtu = 1380u;
    (void)modem_copy_str(sa->iface_name, sizeof(sa->iface_name), "epdg0");
}

static void test_static_layout_and_hashes(void)
{
    CHK(sizeof(ikev2_hdr_t) == 28u);
    CHK(sizeof(ikev2_payload_hdr_t) == 4u);
    CHK(offsetof(ikev2_hdr_t, length) == 0x18u);

    uint8_t d32[32], d16[16];
    char hex[65];

    /* FIPS 180-4 SHA-256 golden vectors */
    xcap_sha256((const uint8_t *)"", 0u, d32);
    to_hex(d32, 32u, hex);
    CHK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    xcap_sha256((const uint8_t *)"abc", 3u, d32);
    to_hex(d32, 32u, hex);
    CHK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    /* Multi-block & padding-boundary SHA-256 / MD5 exact golden vectors (55/56/64/130 B) */
    uint8_t mb[130];
    memset(mb, 'a', sizeof(mb));
    xcap_sha256(mb, 55u, d32); to_hex(d32, 32u, hex);
    CHK(strcmp(hex, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318") == 0);
    xcap_sha256(mb, 56u, d32); to_hex(d32, 32u, hex);
    CHK(strcmp(hex, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a") == 0);
    xcap_sha256(mb, 64u, d32); to_hex(d32, 32u, hex);
    CHK(strcmp(hex, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb") == 0);
    xcap_sha256(mb, 130u, d32); to_hex(d32, 32u, hex);
    CHK(strcmp(hex, "1e3c4f4750c8c29bbfa9ced317788176b156d342e57f7777f62fd7221a44312f") == 0);

    /* RFC 1321 MD5 golden vectors + padding/multi-block boundaries */
    xcap_md5((const uint8_t *)"", 0u, d16);
    to_hex(d16, 16u, hex);
    CHK(strcmp(hex, "d41d8cd98f00b204e9800998ecf8427e") == 0);

    xcap_md5((const uint8_t *)"abc", 3u, d16);
    to_hex(d16, 16u, hex);
    CHK(strcmp(hex, "900150983cd24fb0d6963f7d28e17f72") == 0);

    xcap_md5(mb, 55u, d16); to_hex(d16, 16u, hex);
    CHK(strcmp(hex, "ef1772b6dff9a122358552954ad0df65") == 0);
    xcap_md5(mb, 56u, d16); to_hex(d16, 16u, hex);
    CHK(strcmp(hex, "3b0c8ac703f828b04c6c197006d17218") == 0);
    xcap_md5(mb, 64u, d16); to_hex(d16, 16u, hex);
    CHK(strcmp(hex, "014842d480b571495a4a0363793f7367") == 0);
    xcap_md5(mb, 130u, d16); to_hex(d16, 16u, hex);
    CHK(strcmp(hex, "e016e4ccc7fdaea56fc377600b58c4cb") == 0);

    /* Constant-time string eq */
    CHK(xcap_ct_streq("abc", "abc") == 0);
    CHK(xcap_ct_streq("abc", "abd") != 0);
    CHK(xcap_ct_streq("abc", "ab") != 0);
    CHK(xcap_ct_streq(NULL, "a") != 0);
}

static void test_xcap_simservs_full_roundtrip(void)
{
    xcap_simservs_t *orig = (xcap_simservs_t *)calloc(1u, sizeof(*orig));
    xcap_simservs_t *rt   = (xcap_simservs_t *)calloc(1u, sizeof(*rt));
    char *xml = (char *)malloc(16384u);
    CHK(orig && rt && xml);
    if (!orig || !rt || !xml) {
        free(orig); free(rt); free(xml);
        return;
    }

    xcap_simservs_init(orig);
    /* CDIV: all 4 rules (CFU, CFB, CFNRy, CFNRc) + NoReplyTimer */
    orig->cdiv.present = true;
    orig->cdiv.active = true;
    orig->cdiv.has_no_reply_timer = true;
    orig->cdiv.no_reply_timer_sec = 25u;

    orig->cdiv.rules[XCAP_CDIV_CFU].present = true;
    orig->cdiv.rules[XCAP_CDIV_CFU].active = false; /* deactivated */
    (void)modem_copy_str(orig->cdiv.rules[XCAP_CDIV_CFU].id, 64u, "cfu-rule");
    (void)modem_copy_str(orig->cdiv.rules[XCAP_CDIV_CFU].target, 128u, "tel:+15550100");
    orig->cdiv.rules[XCAP_CDIV_CFU].media = XCAP_MEDIA_AUDIO;
    orig->cdiv.rules[XCAP_CDIV_CFU].has_notify_caller = true;
    orig->cdiv.rules[XCAP_CDIV_CFU].notify_caller = true;

    orig->cdiv.rules[XCAP_CDIV_CFB].present = true;
    orig->cdiv.rules[XCAP_CDIV_CFB].active = true;
    (void)modem_copy_str(orig->cdiv.rules[XCAP_CDIV_CFB].id, 64u, "cfb-rule");
    (void)modem_copy_str(orig->cdiv.rules[XCAP_CDIV_CFB].target, 128u, "sip:vm-busy@ims.example.invalid");
    orig->cdiv.rules[XCAP_CDIV_CFB].media = XCAP_MEDIA_ALL;

    orig->cdiv.rules[XCAP_CDIV_CFNRY].present = true;
    orig->cdiv.rules[XCAP_CDIV_CFNRY].active = true;
    (void)modem_copy_str(orig->cdiv.rules[XCAP_CDIV_CFNRY].id, 64u, "cfnry-rule");
    (void)modem_copy_str(orig->cdiv.rules[XCAP_CDIV_CFNRY].target, 128u, "sips:vm-nry@ims.example.invalid;user=phone");
    orig->cdiv.rules[XCAP_CDIV_CFNRY].media = XCAP_MEDIA_VIDEO;
    orig->cdiv.rules[XCAP_CDIV_CFNRY].has_notify_served_user = true;
    orig->cdiv.rules[XCAP_CDIV_CFNRY].notify_served_user = false;
    orig->cdiv.rules[XCAP_CDIV_CFNRY].has_reveal_id_to_caller = true;
    orig->cdiv.rules[XCAP_CDIV_CFNRY].reveal_id_to_caller = true;

    orig->cdiv.rules[XCAP_CDIV_CFNRC].present = true;
    orig->cdiv.rules[XCAP_CDIV_CFNRC].active = true;
    (void)modem_copy_str(orig->cdiv.rules[XCAP_CDIV_CFNRC].id, 64u, "cfnrc-rule");
    (void)modem_copy_str(orig->cdiv.rules[XCAP_CDIV_CFNRC].target, 128u, "tel:+15550109");

    /* CW, OIP, OIR, TIP, TIR */
    orig->cw.present = true;  orig->cw.active = true;
    orig->oip.present = true; orig->oip.active = true;
    orig->oir.present = true; orig->oir.active = true;
    orig->oir.default_behaviour = XCAP_BEHAVIOUR_RESTRICTED;
    orig->tip.present = true; orig->tip.active = false;
    orig->tir.present = true; orig->tir.active = true;
    orig->tir.default_behaviour = XCAP_BEHAVIOUR_NOT_RESTRICTED;

    /* ICB & OCB */
    orig->icb.present = true; orig->icb.active = true; orig->icb.rule_count = 2u;
    (void)modem_copy_str(orig->icb.rules[0].id, 64u, "icb-anon");
    orig->icb.rules[0].active = true; orig->icb.rules[0].allow = false;
    orig->icb.rules[0].cond_anonymous = true;
    orig->icb.rules[0].cond_roaming = true;
    (void)modem_copy_str(orig->icb.rules[1].id, 64u, "icb-id");
    orig->icb.rules[1].active = false; orig->icb.rules[1].allow = true;
    orig->icb.rules[1].has_identity = true;
    (void)modem_copy_str(orig->icb.rules[1].identity, 128u, "sip:caller@ims.example.invalid");
    orig->icb.rules[1].media = XCAP_MEDIA_AUDIO;

    orig->ocb.present = true; orig->ocb.active = true; orig->ocb.rule_count = 1u;
    (void)modem_copy_str(orig->ocb.rules[0].id, 64u, "ocb-intl");
    orig->ocb.rules[0].active = true; orig->ocb.rules[0].allow = false;
    orig->ocb.rules[0].cond_international = true;
    orig->ocb.rules[0].cond_international_ex_hc = true;

    size_t xlen = 0u;
    CHK(xcap_simservs_build(orig, xml, 16384u, &xlen) == 0);
    CHK(xlen > 200u);
    CHK(xcap_simservs_parse(xml, xlen, rt) == 0);
    CHK(xcap_simservs_equal(orig, rt));
    CHK(rt->parsed_node_count > 10u && rt->max_depth_seen <= 7u);

    /* Too-small output buffer returns -ENOSPC */
    char tiny[32];
    CHK(xcap_simservs_build(orig, tiny, sizeof(tiny), NULL) == -ENOSPC);

    /* Overlap check */
    CHK(xcap_simservs_parse((const char *)rt, 32u, rt) == -EINVAL);
    CHK(xcap_simservs_build(orig, (char *)orig, sizeof(*orig), NULL) == -EINVAL);

    /* Carrier-style namespace prefixed XML + BOM + valid comment + predefined entities */
    const char *prefixed =
        "\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<!-- carrier TAS snapshot -->\n"
        "<ss:simservs xmlns:ss=\"http://uri.etsi.org/ngn/params/xml/simservs/xcap\""
        " xmlns:cp=\"urn:ietf:params:xml:ns:common-policy\">\n"
        "  <ss:communication-waiting active='true'/>\n"
        "  <ss:communication-diversion active=\"true\">\n"
        "    <ss:no-reply-timer>30</ss:no-reply-timer>\n"
        "    <cp:ruleset>\n"
        "      <cp:rule id=\"r1\">\n"
        "        <cp:conditions><ss:no-answer/></cp:conditions>\n"
        "        <cp:actions><ss:forward-to>"
        "<ss:target>tel:&#43;15550123</ss:target>"
        "</ss:forward-to></cp:actions>\n"
        "      </cp:rule>\n"
        "    </cp:ruleset>\n"
        "  </ss:communication-diversion>\n"
        "</ss:simservs>\n";
    CHK(xcap_simservs_parse(prefixed, strlen(prefixed), rt) == 0);
    CHK(rt->cw.present && rt->cw.active);
    CHK(rt->cdiv.has_no_reply_timer && rt->cdiv.no_reply_timer_sec == 30u);
    CHK(strcmp(rt->cdiv.rules[XCAP_CDIV_CFNRY].target, "tel:+15550123") == 0);

    free(orig); free(rt); free(xml);
}

static void test_xcap_xml_security_and_bombs(void)
{
    xcap_simservs_t *doc = (xcap_simservs_t *)calloc(1u, sizeof(*doc));
    CHK(doc != NULL);
    if (!doc) return;

    /* 1. XXE / DTD / ENTITY / Billion Laughs / CDATA / PI */
    const char *xxe_cases[] = {
        "<!DOCTYPE simservs SYSTEM \"http://attacker.invalid/x.dtd\"><simservs/>",
        "<!DOCTYPE simservs [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><simservs>&xxe;</simservs>",
        "<!DOCTYPE l [<!ENTITY a \"lol\"><!ENTITY b \"&a;&a;\">]><simservs>&b;</simservs>",
        "<simservs><!ENTITY a \"b\"/></simservs>",
        "<simservs><![CDATA[hello]]></simservs>",
        "<simservs><?target data?></simservs>",
        "<?xml version=\"1.0\"?><?xml version=\"1.0\"?><simservs/>",
        "  <?xml version=\"1.0\"?><simservs/>",
        "<simservs><communication-waiting active=\"&custom;\"/></simservs>",
        "<simservs>&unknown;</simservs>",
        "<simservs><communication-waiting active=\"true&#x00;\"/></simservs>",
        "<simservs><communication-waiting active=\"true&;\"/></simservs>",
        "<simservs><communication-waiting active=\"true&#x0d;\"/></simservs>",
        "<simservs>&#xD800;</simservs>",
        "<simservs>&#x110000;</simservs>",
    };
    for (size_t i = 0u; i < sizeof(xxe_cases) / sizeof(xxe_cases[0]); i++) {
        int rc = xcap_simservs_parse(xxe_cases[i], strlen(xxe_cases[i]), doc);
        CHK(rc < 0);
    }

    /* 2. Malformed XML, duplicate attrs, double root, bad comment, invalid booleans/targets */
    const char *bad_xml[] = {
        "<not-simservs/>",
        "<simservs></other>",
        "<simservs><communication-waiting active=\"true\"></simservs>",
        "<simservs/><simservs/>",
        "<simservs/>garbage",
        "garbage<simservs/>",
        "<simservs><!-- bad -- comment --></simservs>",
        "<simservs><!-- unterminated",
        "<simservs><communication-waiting active=\"yes\"/></simservs>",
        "<simservs><communication-waiting active=\"true\"active=\"false\"/></simservs>",
        "<simservs><communication-waiting active=\"true\" active=\"false\"/></simservs>",
        "<simservs><communication-waiting active=\"true\"/><communication-waiting active=\"false\"/></simservs>",
        "<simservs><communication-diversion><NoReplyTimer>4</NoReplyTimer></communication-diversion></simservs>",
        "<simservs><communication-diversion><NoReplyTimer>181</NoReplyTimer></communication-diversion></simservs>",
        "<simservs><communication-diversion><ruleset><rule id=\"r\"><conditions><busy/><no-answer/></conditions></rule></ruleset></communication-diversion></simservs>",
        "<simservs><communication-diversion><ruleset><rule id=\"r\"><actions><forward-to><target>http://evil.invalid/</target></forward-to></actions></rule></ruleset></communication-diversion></simservs>",
        "<simservs><communication-diversion><ruleset><rule id=\"r\"><actions><forward-to><target>sip:a\r\nb@c</target></forward-to></actions></rule></ruleset></communication-diversion></simservs>",
        "<simservs><communication-diversion><ruleset><rule id=\"r\"><actions><forward-to/></actions></rule></ruleset></communication-diversion></simservs>",
        "<simservs><originating-identity-presentation-restriction><default-behaviour>bogus</default-behaviour></originating-identity-presentation-restriction></simservs>",
        "<simservs>]]></simservs>",
        "<simservs><a:b:c/></simservs>",
        "<simservs>\xC0\xAF</simservs>", /* overlong UTF-8 */
        "<simservs>\xED\xA0\x80</simservs>", /* UTF-8 surrogate */
    };
    for (size_t i = 0u; i < sizeof(bad_xml) / sizeof(bad_xml[0]); i++) {
        CHK(xcap_simservs_parse(bad_xml[i], strlen(bad_xml[i]), doc) < 0);
    }

    /* Embedded NUL */
    const char nul_xml[] = "<simservs>\0</simservs>";
    CHK(xcap_simservs_parse(nul_xml, sizeof(nul_xml) - 1u, doc) == -EBADMSG);

    /* 3. Depth bomb (> XCAP_MAX_DEPTH = 16) */
    char dbomb[1024];
    size_t p = 0u;
    p += (size_t)snprintf(dbomb + p, sizeof(dbomb) - p, "<simservs>");
    for (unsigned int d = 0u; d < XCAP_MAX_DEPTH + 4u; d++) {
        p += (size_t)snprintf(dbomb + p, sizeof(dbomb) - p, "<a>");
    }
    for (unsigned int d = 0u; d < XCAP_MAX_DEPTH + 4u; d++) {
        p += (size_t)snprintf(dbomb + p, sizeof(dbomb) - p, "</a>");
    }
    p += (size_t)snprintf(dbomb + p, sizeof(dbomb) - p, "</simservs>");
    CHK(xcap_simservs_parse(dbomb, p, doc) == -E2BIG);

    /* 4. Node-count bomb (> XCAP_MAX_NODES = 256) */
    char nbomb[4096];
    p = (size_t)snprintf(nbomb, sizeof(nbomb), "<simservs>");
    for (unsigned int n = 0u; n < XCAP_MAX_NODES + 5u; n++) {
        p += (size_t)snprintf(nbomb + p, sizeof(nbomb) - p, "<x/>");
    }
    p += (size_t)snprintf(nbomb + p, sizeof(nbomb) - p, "</simservs>");
    CHK(xcap_simservs_parse(nbomb, p, doc) == -E2BIG);

    /* 5. Oversized XML (> XCAP_MAX_XML_BYTES) */
    CHK(xcap_simservs_parse("<simservs/>", XCAP_MAX_XML_BYTES + 1u, doc) == -E2BIG);

    /* 6. Duplicate ICB rule id & >16 barring rules */
    const char *dup_icb =
        "<simservs><incoming-communication-barring active=\"true\"><ruleset>"
        "<rule id=\"x\"><actions><allow>false</allow></actions></rule>"
        "<rule id=\"x\"><actions><allow>false</allow></actions></rule>"
        "</ruleset></incoming-communication-barring></simservs>";
    CHK(xcap_simservs_parse(dup_icb, strlen(dup_icb), doc) == -EBADMSG);

    char big_icb[4096];
    p = (size_t)snprintf(big_icb, sizeof(big_icb),
                         "<simservs><incoming-communication-barring active=\"true\"><ruleset>");
    for (unsigned int i = 0u; i < XCAP_MAX_BARRING_RULES + 1u; i++) {
        p += (size_t)snprintf(big_icb + p, sizeof(big_icb) - p, "<rule id=\"r%u\"/>", i);
    }
    p += (size_t)snprintf(big_icb + p, sizeof(big_icb) - p,
                          "</ruleset></incoming-communication-barring></simservs>");
    CHK(xcap_simservs_parse(big_icb, p, doc) == -E2BIG);

    /* Adversarial regression checks (Round 1 hardening) */
    CHK(xcap_simservs_parse("<?xml bogus?><simservs/>", 24u, doc) == -EBADMSG);
    CHK(xcap_simservs_parse("<?xml version=\"2.0\"?><simservs/>", 32u, doc) == -EBADMSG);
    CHK(xcap_simservs_parse("<?xml version=\"1.0\" encoding=\"UTF-7\"?><simservs/>", 49u, doc) == -ENOTSUP);
    CHK(xcap_simservs_parse("<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?><simservs/>", 66u, doc) == 0);
    CHK(!xcap_validate_target_uri("sip:alice%0d%0a@ims.example.invalid"));
    CHK(!xcap_validate_target_uri("sip:alice%00@ims.example.invalid"));
    CHK(!xcap_validate_target_uri("sip:;user=phone"));
    CHK(!xcap_validate_target_uri("tel:123+456"));
    CHK(xcap_validate_target_uri("tel:5550100;phone-context=+1"));
    CHK(xcap_validate_target_uri("sip:alice%2B1@ims.example.invalid"));

    /* Round 2 adversarial XML & target-URI regressions */
    const char *r2_bad_xml[] = {
        /* Mixed-content element splitting inside simple text elements */
        "<simservs><communication-diversion active=\"true\"><ruleset><rule id=\"r1\">"
        "<actions><forward-to><target>sip:alice<x/>@ims.example.invalid</target></forward-to></actions>"
        "</rule></ruleset></communication-diversion></simservs>",
        "<simservs><communication-diversion><NoReplyTimer>2<x/>0</NoReplyTimer></communication-diversion></simservs>",
        "<simservs><communication-waiting active=\"true\"><x/></communication-waiting></simservs>",
        /* Stray non-whitespace text inside known containers & empty elements */
        "<simservs>STRAY</simservs>",
        "<simservs>&#65;</simservs>",
        "<simservs><communication-waiting active=\"true\">JUNK</communication-waiting></simservs>",
        "<simservs><communication-diversion active=\"true\">JUNK</communication-diversion></simservs>",
        /* Duplicate ruleset / CDIV rule id / conditions / actions / media / identity / one / notify / conds */
        "<simservs><communication-diversion active=\"true\"><ruleset/><ruleset/></communication-diversion></simservs>",
        "<simservs><communication-diversion active=\"true\"><ruleset>"
        "<rule id=\"dup\"><actions><forward-to><target>tel:+1</target></forward-to></actions></rule>"
        "<rule id=\"dup\"><conditions><busy/></conditions><actions><forward-to><target>tel:+2</target></forward-to></actions></rule>"
        "</ruleset></communication-diversion></simservs>",
        "<simservs><communication-diversion active=\"true\"><ruleset><rule id=\"r1\">"
        "<conditions><media>audio</media><media>video</media></conditions>"
        "<actions><forward-to><target>tel:+1</target></forward-to></actions>"
        "</rule></ruleset></communication-diversion></simservs>",
        "<simservs><communication-diversion active=\"true\"><ruleset><rule id=\"r1\">"
        "<conditions/><conditions/>"
        "<actions><forward-to><target>tel:+1</target></forward-to></actions>"
        "</rule></ruleset></communication-diversion></simservs>",
        "<simservs><communication-diversion active=\"true\"><ruleset><rule id=\"r1\">"
        "<conditions><busy/><busy/></conditions>"
        "<actions><forward-to><target>tel:+1</target></forward-to></actions>"
        "</rule></ruleset></communication-diversion></simservs>",
        "<simservs><communication-diversion active=\"true\"><ruleset><rule id=\"r1\">"
        "<actions><forward-to><target>tel:+1</target><notify-caller>true</notify-caller>"
        "<notify-caller>false</notify-caller></forward-to></actions>"
        "</rule></ruleset></communication-diversion></simservs>",
        /* Deactivated CDIV rule with forward-to missing required <target> */
        "<simservs><communication-diversion active=\"true\"><ruleset><rule id=\"r1\">"
        "<conditions><rule-deactivated/></conditions>"
        "<actions><forward-to><notify-caller>true</notify-caller></forward-to></actions>"
        "</rule></ruleset></communication-diversion></simservs>",
        "<simservs><incoming-communication-barring active=\"true\"><ruleset><rule id=\"r1\">"
        "<conditions><identity><one id=\"tel:+1\"/><one id=\"tel:+2\"/></identity></conditions>"
        "<actions><allow>false</allow></actions></rule></ruleset></incoming-communication-barring></simservs>",
        "<simservs><incoming-communication-barring active=\"true\"><ruleset><rule id=\"r1\">"
        "<conditions><anonymous/><anonymous/></conditions>"
        "<actions><allow>false</allow></actions></rule></ruleset></incoming-communication-barring></simservs>",
        /* XMLDecl attribute out of order returns -EBADMSG */
        "<?xml version=\"1.0\" standalone=\"yes\" encoding=\"UTF-8\"?><simservs/>",
    };
    for (size_t i = 0u; i < sizeof(r2_bad_xml) / sizeof(r2_bad_xml[0]); i++) {
        CHK(xcap_simservs_parse(r2_bad_xml[i], strlen(r2_bad_xml[i]), doc) == -EBADMSG);
    }
    /* Unknown forward-compatible extension element with text at depth 2 remains allowed */
    const char *ext_ok = "<simservs><ext:custom xmlns:ext=\"urn:x\">ok</ext:custom></simservs>";
    CHK(xcap_simservs_parse(ext_ok, strlen(ext_ok), doc) == 0);

    /* xcap_simservs_build clears out_buf on validation error and rejects dup CDIV rule id / notify w/o target */
    char err_xml[256];
    xcap_simservs_init(doc);
    doc->cdiv.present = true; doc->cdiv.has_no_reply_timer = true; doc->cdiv.no_reply_timer_sec = 999u;
    CHK(xcap_simservs_build(doc, err_xml, sizeof(err_xml), NULL) == -EINVAL && err_xml[0] == '\0');
    xcap_simservs_init(doc);
    doc->cdiv.present = true;
    doc->cdiv.rules[XCAP_CDIV_CFU].present = true; doc->cdiv.rules[XCAP_CDIV_CFU].active = true;
    (void)modem_copy_str(doc->cdiv.rules[XCAP_CDIV_CFU].id, 64u, "dup");
    (void)modem_copy_str(doc->cdiv.rules[XCAP_CDIV_CFU].target, 128u, "tel:+1");
    doc->cdiv.rules[XCAP_CDIV_CFB].present = true; doc->cdiv.rules[XCAP_CDIV_CFB].active = true;
    (void)modem_copy_str(doc->cdiv.rules[XCAP_CDIV_CFB].id, 64u, "dup");
    (void)modem_copy_str(doc->cdiv.rules[XCAP_CDIV_CFB].target, 128u, "tel:+2");
    CHK(xcap_simservs_build(doc, err_xml, sizeof(err_xml), NULL) == -EINVAL && err_xml[0] == '\0');
    xcap_simservs_init(doc);
    doc->cdiv.present = true;
    doc->cdiv.rules[XCAP_CDIV_CFU].present = true; doc->cdiv.rules[XCAP_CDIV_CFU].active = false;
    (void)modem_copy_str(doc->cdiv.rules[XCAP_CDIV_CFU].id, 64u, "r1");
    doc->cdiv.rules[XCAP_CDIV_CFU].has_notify_caller = true;
    CHK(xcap_simservs_build(doc, err_xml, sizeof(err_xml), NULL) == -EINVAL && err_xml[0] == '\0');

    /* Strict RFC 3966 tel: & RFC 3261 sip: target checks */
    CHK(!xcap_validate_target_uri("tel:---;phone-context=+1"));
    CHK(!xcap_validate_target_uri("tel:abc123"));
    CHK(!xcap_validate_target_uri("tel:123=456"));
    CHK(!xcap_validate_target_uri("tel:+15550100;"));
    CHK(!xcap_validate_target_uri("tel:+15550100;;a=1"));
    CHK(!xcap_validate_target_uri("sip:user@bad-.example.invalid"));
    CHK(!xcap_validate_target_uri("sip:user@ims.example.invalid:0"));
    CHK(!xcap_validate_target_uri("sip:user@ims.example.invalid:05060"));
    CHK(!xcap_validate_target_uri("sip:user@[::::]"));
    CHK(!xcap_validate_target_uri("sip:user@ims.example.invalid;"));
    CHK(xcap_validate_target_uri("sip:user@[2001:db8::1]:5061;user=phone"));
    CHK(xcap_validate_target_uri("sip:+15550100;cic=+1@ims.example.invalid;user=phone"));

    free(doc);
}

static void test_xcap_uri_auth_etag_http(void)
{
    /* RFC 4825 URI build & parse round-trip (users + node selector + query + IPv6 + global) */
    xcap_uri_t u, up;
    memset(&u, 0, sizeof(u));
    u.scheme = XCAP_SCHEME_HTTPS;
    (void)modem_copy_str(u.host, sizeof(u.host), "xcap.ims.example.invalid");
    u.port = 8443u;
    (void)modem_copy_str(u.root_prefix, sizeof(u.root_prefix), "services/ut");
    (void)modem_copy_str(u.auid, sizeof(u.auid), XCAP_AUID_SIMSERVS);
    (void)modem_copy_str(u.xui, sizeof(u.xui), "sip:alice@ims.example.invalid");
    (void)modem_copy_str(u.document, sizeof(u.document), "index");
    (void)modem_copy_str(u.node_selector, sizeof(u.node_selector), "simservs/communication-diversion");
    (void)modem_copy_str(u.ns_bindings, sizeof(u.ns_bindings), "xmlns(ss=http://uri.etsi.org/ngn)");

    char buf[1024];
    size_t blen = 0u;
    CHK(xcap_uri_build(&u, buf, sizeof(buf), &blen) == 0);
    CHK(strstr(buf, "sip%3Aalice%40ims.example.invalid") != NULL);
    CHK(xcap_uri_parse(buf, blen, &up) == 0);
    CHK(up.scheme == XCAP_SCHEME_HTTPS && up.port == 8443u);
    CHK(strcmp(up.root_prefix, "services/ut") == 0);
    CHK(strcmp(up.xui, "sip:alice@ims.example.invalid") == 0);
    CHK(strcmp(up.node_selector, "simservs/communication-diversion") == 0);
    CHK(strcmp(up.ns_bindings, "xmlns(ss=http://uri.etsi.org/ngn)") == 0);

    /* Unencoded literal XUI & IPv6 host & global tree */
    const char *v6u = "http://[2001:db8::1]:8080/xcap-caps/global/index";
    CHK(xcap_uri_parse(v6u, strlen(v6u), &up) == 0);
    CHK(up.is_global && up.port == 8080u && strcmp(up.host, "[2001:db8::1]") == 0);

    const char *litu = "https://xcap.example.invalid/simservs.ngn.etsi.org/users/tel:+15550100/index";
    CHK(xcap_uri_parse(litu, strlen(litu), &up) == 0);
    CHK(strcmp(up.xui, "tel:+15550100") == 0);

    /* Path traversal, CRLF, double-encoding, userinfo, port=0/65536 rejections */
    const char *bad_uris[] = {
        "ftp://xcap.example.invalid/simservs/global/index",
        "https://user@xcap.example.invalid/simservs/global/index",
        "https://xcap.example.invalid:0/simservs/global/index",
        "https://xcap.example.invalid:65536/simservs/global/index",
        "https://xcap.example.invalid/../simservs/global/index",
        "https://xcap.example.invalid/simservs/users/../index",
        "https://xcap.example.invalid/simservs/users/%2e%2e/index",
        "https://xcap.example.invalid/simservs/users/%2E./index",
        "https://xcap.example.invalid/simservs/users/a%2fb/index",
        "https://xcap.example.invalid/simservs/users/a%5cb/index",
        "https://xcap.example.invalid/simservs/users/a%00b/index",
        "https://xcap.example.invalid/simservs/users/a%0db/index",
        "https://xcap.example.invalid/simservs/users/a%252eb/index",
        "https://xcap.example.invalid/simservs/users/a%2/index",
        "https://xcap.example.invalid/simservs/users/a%ZZ/index",
        "https://xcap.example.invalid/simservs/global/index/~~/a/../b",
        "https://xcap.example.invalid/simservs/global/index/~~/a/%2e%2e/b",
        "https://xcap.example.invalid/simservs/global/index\r\nX-Inj: 1",
        "https://xcap.example.invalid//simservs/global/index",
        "https://xcap.example.invalid/simservs/global/index#frag",
        "https://xcap.example.invalid:08443/simservs/global/index",
        "https://xcap.example.invalid./simservs/global/index",
        "https://bad-.example.invalid/simservs/global/index",
        "https://xcap.example.invalid/simservs/global/index/~~/a/~~/b",
        "https://xcap.example.invalid/simservs/global/index?xmlns(a=b)%0d%0a",
        "https://[::::]/simservs/global/index",
        "https://[::1::2]/simservs/global/index",
        "https://[1:2:3:4:5:6:7:8:9]/simservs/global/index",
        "https://[1:2:3:4:5:6:7::8]/simservs/global/index",
        "https://[12345::1]/simservs/global/index",
        "https://[:1]/simservs/global/index",
        "https://[::ffff:999.0.2.1]/simservs/global/index",
        "https://xcap.example.invalid/simservs/global/~~",
        "https://xcap.example.invalid/~~/global/index",
    };
    for (size_t i = 0u; i < sizeof(bad_uris) / sizeof(bad_uris[0]); i++) {
        memset(&up, 0x5A, sizeof(up));
        CHK(xcap_uri_parse(bad_uris[i], strlen(bad_uris[i]), &up) < 0);
        if (i >= 1u) {
            /* Ensure partial host is cleared after early validation failures */
            CHK(up.host[0] == '\0' || (unsigned char)up.host[0] == 0x5Au);
        }
    }
    memset(&up, 0, sizeof(up));
    CHK(xcap_uri_parse("https://leaked.invalid/bad//path", 32u, &up) < 0 && up.host[0] == '\0');
    /* Valid IPv4-mapped IPv6 literal & 15-segment root_prefix round-trip */
    const char *v6m = "https://[::ffff:192.0.2.1]/xcap-caps/global/index";
    CHK(xcap_uri_parse(v6m, strlen(v6m), &up) == 0);
    xcap_uri_t multi_u;
    memset(&multi_u, 0, sizeof(multi_u));
    multi_u.scheme = XCAP_SCHEME_HTTPS;
    (void)modem_copy_str(multi_u.host, sizeof(multi_u.host), "x.invalid");
    (void)modem_copy_str(multi_u.root_prefix, sizeof(multi_u.root_prefix),
                         "a/b/c/d/e/f/g/h/i/j/k/l/m/n/o");
    (void)modem_copy_str(multi_u.auid, sizeof(multi_u.auid), "simservs");
    multi_u.is_global = true;
    (void)modem_copy_str(multi_u.document, sizeof(multi_u.document), "index");
    CHK(xcap_uri_build(&multi_u, buf, sizeof(buf), &blen) == 0);
    CHK(xcap_uri_parse(buf, blen, &up) == 0 && strcmp(up.root_prefix, multi_u.root_prefix) == 0);
    /* Reserved XUI "~~" (literal or %7e%7e) must be rejected so /~~/ separator cannot collide */
    CHK(xcap_pct_encode_xui("~~", buf, sizeof(buf), NULL) == -EPERM);
    CHK(xcap_pct_decode_xui("%7e%7e", 6u, buf, sizeof(buf), NULL) == -EPERM);
    CHK(xcap_uri_parse("https://x.invalid/simservs/users/%7e%7e/index", 45u, &up) == -EPERM);
    /* Exact 1023B (max valid) vs 1024B (-ENAMETOOLONG regardless of out_cap) URI boundary */
    xcap_uri_t edge_u;
    memset(&edge_u, 0, sizeof(edge_u));
    edge_u.scheme = XCAP_SCHEME_HTTPS;
    /* 4 labels of 60 chars + 3 dots = 243 chars */
    memset(edge_u.host, 'h', 243u);
    edge_u.host[60] = '.'; edge_u.host[121] = '.'; edge_u.host[182] = '.';
    edge_u.host[243] = '\0';
    memset(edge_u.root_prefix, 'p', 127u); edge_u.root_prefix[63] = '/'; edge_u.root_prefix[127] = '\0';
    memset(edge_u.auid, 'a', 63u); edge_u.auid[63] = '\0';
    edge_u.is_global = false;
    memset(edge_u.xui, 'u', 200u); edge_u.xui[200] = '\0';
    memset(edge_u.document, 'd', 63u); edge_u.document[63] = '\0';
    memset(edge_u.node_selector, 'n', 255u); edge_u.node_selector[255] = '\0';
    /* Current len = 8 + 243 + 1 + 127 + 1 + 63 + 7 + 200 + 1 + 63 + 4 + 255 = 973; add ? + 49 = 1023 */
    memset(edge_u.ns_bindings, 'q', 49u); edge_u.ns_bindings[49] = '\0';
    char big_ubuf[2048];
    CHK(xcap_uri_build(&edge_u, buf, XCAP_MAX_URI_LEN, &blen) == 0 && blen == 1023u);
    CHK(xcap_uri_build(&edge_u, big_ubuf, 1023u, NULL) == -ENOSPC && big_ubuf[0] == '\0');
    CHK(xcap_uri_parse(buf, blen, &up) == 0 && strlen(up.ns_bindings) == 49u);
    edge_u.ns_bindings[49] = 'q'; edge_u.ns_bindings[50] = '\0'; /* 1024B -> -ENAMETOOLONG */
    CHK(xcap_uri_build(&edge_u, buf, XCAP_MAX_URI_LEN, NULL) == -ENAMETOOLONG);
    CHK(xcap_uri_build(&edge_u, big_ubuf, sizeof(big_ubuf), NULL) == -ENAMETOOLONG);
    /* Over-63-char DNS label rejected */
    char long_lbl[128];
    memset(long_lbl, 'a', 64u);
    (void)modem_copy_str(long_lbl + 64u, sizeof(long_lbl) - 64u, ".invalid");
    char long_u[192];
    int lulen = snprintf(long_u, sizeof(long_u), "https://%s/auid/global/index", long_lbl);
    CHK(lulen > 0 && xcap_uri_parse(long_u, (size_t)lulen, &up) == -EINVAL);

    /* Official RFC 2617 Sec. 3.5 MD5 vector */
    xcap_auth_ctx_t actx;
    char ahdr[1024];
    xcap_auth_init(&actx, XCAP_AUTH_MODE_DIGEST);
    const char *ch2617 =
        "Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\", "
        "nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", "
        "opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"";
    CHK(xcap_auth_on_challenge(&actx, ch2617) == 0);
    CHK(actx.state == XCAP_AUTH_STATE_CHALLENGED);
    const char *pw2617 = "Circle Of Life";
    CHK(xcap_auth_build_authorization(&actx, "GET", "/dir/index.html", "Mufasa",
                                      (const uint8_t *)pw2617, strlen(pw2617),
                                      "0a4f113b", ahdr, sizeof(ahdr), NULL) == 0);
    CHK(strstr(ahdr, "response=\"6629fae49393a05397450978507c4ef1\"") != NULL);
    /* Verify rspauth in Authentication-Info */
    CHK(xcap_auth_on_response(&actx, 200u, NULL,
                              "rspauth=\"376602cfd2f4e8e5e78b948a85263e85\", nextnonce=\"nxt1\"") == 0);
    CHK(actx.state == XCAP_AUTH_STATE_AUTHENTICATED);
    CHK(strcmp(actx.challenge.nonce, "nxt1") == 0 && actx.nc == 0u);
    /* Tampered rspauth must fail */
    CHK(xcap_auth_build_authorization(&actx, "GET", "/dir/index.html", "Mufasa",
                                      (const uint8_t *)pw2617, strlen(pw2617),
                                      "0a4f113b", ahdr, sizeof(ahdr), NULL) == 0);
    CHK(xcap_auth_on_response(&actx, 200u, NULL,
                              "rspauth=\"00000000000000000000000000000000\"") == -EACCES);
    xcap_auth_clear(&actx);

    /* Official RFC 7616 Sec. 3.9.1 SHA-256 vector */
    xcap_auth_init(&actx, XCAP_AUTH_MODE_GBA_U);
    const char *ch7616 =
        "Digest realm=\"http-auth@example.org\", qop=\"auth\", algorithm=SHA-256, "
        "nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", "
        "opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"";
    const char *pw7616 = "Circle of Life";
    CHK(xcap_auth_on_challenge(&actx, ch7616) == 0);
    CHK(xcap_auth_build_authorization(&actx, "GET", "/dir/index.html", "Mufasa",
                                      (const uint8_t *)pw7616, strlen(pw7616),
                                      "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
                                      ahdr, sizeof(ahdr), NULL) == 0);
    CHK(strstr(ahdr, "response=\"753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1\"") != NULL);
    CHK(xcap_auth_on_response(&actx, 200u, NULL,
                              "rspauth=\"86d3b25618d41854ca5039a5d7e53ff6355d5134a9b1fb088a78ac3c462195a0\"") == 0);

    /* Bounded stale=true retries (max 2, 3rd returns -EACCES) */
    const char *stale_ch = "Digest realm=\"http-auth@example.org\", qop=\"auth\", algorithm=SHA-256, nonce=\"s1\", stale=true";
    CHK(xcap_auth_on_response(&actx, 401u, stale_ch, NULL) == 0);
    CHK(actx.state == XCAP_AUTH_STATE_STALE_RETRY);
    CHK(xcap_auth_build_authorization(&actx, "GET", "/dir/index.html", "Mufasa",
                                      (const uint8_t *)pw7616, strlen(pw7616),
                                      "cn2", ahdr, sizeof(ahdr), NULL) == 0);
    CHK(xcap_auth_on_response(&actx, 401u, stale_ch, NULL) == 0);
    CHK(xcap_auth_build_authorization(&actx, "GET", "/dir/index.html", "Mufasa",
                                      (const uint8_t *)pw7616, strlen(pw7616),
                                      "cn3", ahdr, sizeof(ahdr), NULL) == 0);
    CHK(xcap_auth_on_response(&actx, 401u, stale_ch, NULL) == -EACCES);
    CHK(actx.state == XCAP_AUTH_STATE_FAILED);
    xcap_auth_clear(&actx);

    /* SHA-256-sess golden vector: nc=1, nc=2 (new cnonce retains cnonce-prime HA1), nextnonce rotation */
    xcap_auth_init(&actx, XCAP_AUTH_MODE_DIGEST);
    const char *ch_sess =
        "Digest realm=\"http-auth@example.org\", qop=\"auth\", algorithm=SHA-256-sess, "
        "nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\"";
    CHK(xcap_auth_on_challenge(&actx, ch_sess) == 0);
    CHK(xcap_auth_build_authorization(&actx, "GET", "/dir/index.html", "Mufasa",
                                      (const uint8_t *)pw7616, strlen(pw7616),
                                      "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
                                      ahdr, sizeof(ahdr), NULL) == 0);
    CHK(strstr(ahdr, "response=\"2fd51b3a77ad75bad6afad6003e818d767133c46d9e2749e7f5232ae1ea3efd7\"") != NULL);
    /* nc=2 with fresh cnonce must keep initial HA1 computed with nc=1 cnonce-prime (RFC 7616 Sec. 3.4.2) */
    CHK(xcap_auth_build_authorization(&actx, "GET", "/dir/index.html", "Mufasa",
                                      (const uint8_t *)pw7616, strlen(pw7616),
                                      "second_request_fresh_cnonce_9999",
                                      ahdr, sizeof(ahdr), NULL) == 0);
    CHK(strstr(ahdr, "response=\"baac01159b401f8d09c906cb5925f6d11d1d603827e03597bb0a8cf24f884836\"") != NULL);
    CHK(xcap_auth_on_response(&actx, 200u, NULL,
                              "qop=auth, nc=00000002, cnonce=\"second_request_fresh_cnonce_9999\", "
                              "rspauth=\"c2b4fbc8e1a0312fee9734060733da8b9e29d2ca3c91c1504096771824106f05\", "
                              "nextnonce=\"nxt-nonce\"") == 0);
    /* After nextnonce rotation, nc=1 recomputes HA1 with new nonce + new cnonce */
    CHK(xcap_auth_build_authorization(&actx, "GET", "/dir/index.html", "Mufasa",
                                      (const uint8_t *)pw7616, strlen(pw7616),
                                      "third_cnonce_after_nextnonce",
                                      ahdr, sizeof(ahdr), NULL) == 0);
    CHK(strstr(ahdr, "response=\"cac8c5f8c64a49f46f2bc512f264d18cad753ebaaff99dacf68e5fb8085afa9d\"") != NULL);

    /* Nonce-count UINT32_MAX saturation guard (also wipes last_ha1_hex) */
    actx.nc = UINT32_MAX;
    CHK(xcap_auth_build_authorization(&actx, "GET", "/dir/index.html", "Mufasa",
                                      (const uint8_t *)pw7616, strlen(pw7616),
                                      "cn", ahdr, sizeof(ahdr), NULL) == -EOVERFLOW);
    CHK(actx.last_ha1_hex[0] == '\0' && !actx.has_last_tx && !actx.has_sess_cnonce);
    xcap_auth_clear(&actx);

    /* SHA-256-sess without qop must still emit cnonce in Authorization */
    xcap_auth_init(&actx, XCAP_AUTH_MODE_DIGEST);
    CHK(xcap_auth_on_challenge(&actx, "Digest realm=\"r\", nonce=\"n1\", algorithm=SHA-256-sess") == 0);
    CHK(xcap_auth_build_authorization(&actx, "GET", "/x", "u", (const uint8_t *)"p", 1u,
                                      "cn-noqop", ahdr, sizeof(ahdr), NULL) == 0);
    CHK(strstr(ahdr, "cnonce=\"cn-noqop\"") != NULL);
    /* Reject whitespace in request_uri */
    CHK(xcap_auth_build_authorization(&actx, "GET", "/a b", "u", (const uint8_t *)"p", 1u,
                                      "cn-noqop", ahdr, sizeof(ahdr), NULL) == -EPERM);
    xcap_auth_clear(&actx);

    /* Unsupported qop=auth-int only, Basic scheme, duplicate key, CRLF injection */
    xcap_digest_challenge_t dc;
    CHK(xcap_auth_parse_challenge("Basic realm=\"x\"", &dc) == -ENOTSUP);
    CHK(xcap_auth_parse_challenge("Digest realm=\"x\", nonce=\"n\", qop=\"auth-int\"", &dc) == -ENOTSUP);
    CHK(xcap_auth_parse_challenge("Digest realm=\"x\", realm=\"y\", nonce=\"n\"", &dc) == -EBADMSG);
    CHK(xcap_auth_parse_challenge("Digest realm=\"x\r\nEvil: 1\", nonce=\"n\"", &dc) == -EPERM);
    CHK(xcap_auth_parse_challenge("Digest realm=\"x\\\"y\", nonce=\"n\"", &dc) == -EBADMSG);

    /* HTTP/1.1 request builder + CRLF injection + ETag validation + response smuggling */
    xcap_http_req_t hr;
    char hbuf[2048];
    size_t hlen = 0u;
    memset(&hr, 0, sizeof(hr));
    hr.method = XCAP_HTTP_PUT;
    hr.uri = &u;
    hr.intended_identity = "sip:alice@ims.example.invalid";
    hr.etag_cond = XCAP_COND_IF_MATCH;
    hr.etag_value = "\"abc-123\"";
    hr.body_len = 120u;
    hr.gba_u_token = true;
    CHK(xcap_http_build_request(&hr, hbuf, sizeof(hbuf), &hlen) == 0);
    CHK(strstr(hbuf, "If-Match: \"abc-123\"\r\n") != NULL);
    CHK(strstr(hbuf, "3gpp-gba-uicc\r\n") != NULL);
    CHK(strstr(hbuf, "Content-Length: 120\r\n") != NULL);

    hr.user_agent = "Bad\r\nX-Injected: yes";
    CHK(xcap_http_build_request(&hr, hbuf, sizeof(hbuf), &hlen) == -EPERM);
    hr.user_agent = NULL;
    hr.etag_value = "\"bad\"\r\nEvil: 1";
    CHK(xcap_http_build_request(&hr, hbuf, sizeof(hbuf), &hlen) == -EPERM);
    hr.etag_value = "\"ok\"";
    hr.method = XCAP_HTTP_GET; /* body_len=120 invalid on GET */
    CHK(xcap_http_build_request(&hr, hbuf, sizeof(hbuf), &hlen) == -EINVAL);

    /* Error paths must wipe entire output buffer (no residual digest/Authorization bytes) */
    {
        xcap_auth_ctx_t wctx;
        char tiny_auth[220];
        char tiny_http[180];
        const uint8_t wsec[] = "wipe-check-secret";
        bool auth_all_zero = true;
        bool http_all_zero = true;
        xcap_auth_init(&wctx, XCAP_AUTH_MODE_DIGEST);
        CHK(xcap_auth_on_challenge(&wctx,
            "Digest realm=\"ims.example.invalid\", nonce=\"abcdef0123456789\", "
            "qop=\"auth\", algorithm=SHA-256, opaque=\"op99\"") == 0);
        memset(tiny_auth, 0x5A, sizeof(tiny_auth));
        CHK(xcap_auth_build_authorization(&wctx, "GET", "/simservs/users/alice/index",
                                          "alice", wsec, sizeof(wsec) - 1u, "cn123456",
                                          tiny_auth, sizeof(tiny_auth), NULL) == -ENOSPC);
        for (size_t zi = 0u; zi < sizeof(tiny_auth); zi++) {
            if (tiny_auth[zi] != '\0') {
                auth_all_zero = false;
                break;
            }
        }
        CHK(auth_all_zero);
        xcap_auth_clear(&wctx);

        hr.method = XCAP_HTTP_GET;
        hr.body_len = 0u;
        hr.authorization_hdr = "Digest username=\"alice\", response=\"0123456789abcdef0123456789abcdef\"";
        memset(tiny_http, 0x5A, sizeof(tiny_http));
        CHK(xcap_http_build_request(&hr, tiny_http, sizeof(tiny_http), &hlen) == -ENOSPC);
        for (size_t zi = 0u; zi < sizeof(tiny_http); zi++) {
            if (tiny_http[zi] != '\0') {
                http_all_zero = false;
                break;
            }
        }
        CHK(http_all_zero);
        hr.authorization_hdr = NULL;
    }

    /* Response header parser + anti-smuggling */
    xcap_http_resp_t resp;
    const char *ok_resp =
        "HTTP/1.1 200 OK\r\n"
        "ETag: W/\"v42\"\r\n"
        "Content-Length: 12\r\n"
        "Content-Length: 12\r\n"
        "Content-Type: application/simservs+xml\r\n\r\n<simservs/>";
    CHK(xcap_http_parse_response_hdrs(ok_resp, strlen(ok_resp), &resp) == 0);
    CHK(resp.status_code == 200u && resp.has_etag && strcmp(resp.etag, "W/\"v42\"") == 0);
    CHK(resp.has_content_length && resp.content_length == 12u);

    xcap_etag_state_t es;
    xcap_etag_init(&es);
    CHK(xcap_etag_on_response(&es, 200u, resp.etag) == 0 && es.is_weak && es.generation == 1u);
    CHK(xcap_etag_on_response(&es, 412u, NULL) == -EAGAIN && es.conflict);

    const char *smug_te_cl = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n";
    CHK(xcap_http_parse_response_hdrs(smug_te_cl, strlen(smug_te_cl), &resp) == -EPERM);
    const char *smug_dup_cl = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n";
    CHK(xcap_http_parse_response_hdrs(smug_dup_cl, strlen(smug_dup_cl), &resp) == -EPERM);
    const char *smug_lf = "HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n";
    CHK(xcap_http_parse_response_hdrs(smug_lf, strlen(smug_lf), &resp) == -EPERM);
    const char *smug_fold = "HTTP/1.1 200 OK\r\nX-A: 1\r\n folded\r\n\r\n";
    CHK(xcap_http_parse_response_hdrs(smug_fold, strlen(smug_fold), &resp) == -EPERM);
    const char *smug_etag = "HTTP/1.1 200 OK\r\nETag: \"a\"\r\nETag: \"b\"\r\n\r\n";
    CHK(xcap_http_parse_response_hdrs(smug_etag, strlen(smug_etag), &resp) == -EPERM);
    const char *multi_wa =
        "HTTP/1.1 401 Unauthorized\r\n"
        "WWW-Authenticate: Digest realm=\"r\", nonce=\"n1\", algorithm=SHA-256\r\n"
        "WWW-Authenticate: Digest realm=\"r\", nonce=\"n2\", algorithm=MD5\r\n"
        "WWW-Authenticate: Basic realm=\"r\"\r\n\r\n";
    CHK(xcap_http_parse_response_hdrs(multi_wa, strlen(multi_wa), &resp) == 0);
    CHK(strstr(resp.www_authenticate, "SHA-256") != NULL);
    xcap_auth_init(&actx, XCAP_AUTH_MODE_DIGEST);
    CHK(xcap_auth_on_challenge(&actx, ch7616) == 0);
    CHK(xcap_auth_build_authorization(&actx, "GET", "/dir/index.html", "Mufasa",
                                      (const uint8_t *)pw7616, strlen(pw7616),
                                      "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
                                      ahdr, sizeof(ahdr), NULL) == 0);
    CHK(xcap_auth_on_response(&actx, 200u, NULL, "nc=00000002") == -EACCES &&
        actx.last_ha1_hex[0] == '\0' && !actx.has_last_tx);
    /* Failed context must not transition back to AUTHENTICATED on stray 200 OK */
    CHK(xcap_auth_on_response(&actx, 200u, NULL, NULL) == -EPERM);
    CHK(xcap_auth_on_response(&actx, 403u, NULL, NULL) == -EACCES &&
        actx.state == XCAP_AUTH_STATE_FAILED && !actx.has_last_tx);
    xcap_auth_clear(&actx);

    /* Reject Authentication-Info on unauthenticated INIT, unknown key, wrong qop, empty commas */
    xcap_auth_init(&actx, XCAP_AUTH_MODE_DIGEST);
    CHK(xcap_auth_on_response(&actx, 200u, NULL, "nextnonce=\"inj\"") == -EACCES);
    xcap_auth_init(&actx, XCAP_AUTH_MODE_DIGEST);
    CHK(xcap_auth_on_challenge(&actx, ch7616) == 0);
    CHK(xcap_auth_build_authorization(&actx, "GET", "/x", "u", (const uint8_t *)"p", 1u,
                                      "c1", ahdr, sizeof(ahdr), NULL) == 0);
    CHK(xcap_auth_on_response(&actx, 200u, NULL, "qop=auth-int") == -EACCES);
    xcap_auth_init(&actx, XCAP_AUTH_MODE_DIGEST);
    CHK(xcap_auth_on_challenge(&actx, ch7616) == 0);
    CHK(xcap_auth_build_authorization(&actx, "GET", "/x", "u", (const uint8_t *)"p", 1u,
                                      "c1", ahdr, sizeof(ahdr), NULL) == 0);
    CHK(xcap_auth_on_response(&actx, 200u, NULL, "extkey=1") == -EBADMSG);
    xcap_auth_init(&actx, XCAP_AUTH_MODE_DIGEST);
    CHK(xcap_auth_on_challenge(&actx, ch7616) == 0);
    CHK(xcap_auth_build_authorization(&actx, "GET", "/x", "u", (const uint8_t *)"p", 1u,
                                      "c1", ahdr, sizeof(ahdr), NULL) == 0);
    CHK(xcap_auth_on_response(&actx, 200u, NULL, ",,,") == -EBADMSG);
    xcap_auth_clear(&actx);

    /* Conflicting duplicate Authentication-Info, empty auth header, & non-tchar header name */
    const char *dup_ai = "HTTP/1.1 200 OK\r\nAuthentication-Info: nextnonce=\"a\"\r\nAuthentication-Info: nextnonce=\"b\"\r\n\r\n";
    CHK(xcap_http_parse_response_hdrs(dup_ai, strlen(dup_ai), &resp) == -EPERM);
    const char *empty_wa = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate:   \r\n\r\n";
    CHK(xcap_http_parse_response_hdrs(empty_wa, strlen(empty_wa), &resp) == -EBADMSG);
    const char *bad_hname = "HTTP/1.1 200 OK\r\nBad;Name: 1\r\n\r\n";
    CHK(xcap_http_parse_response_hdrs(bad_hname, strlen(bad_hname), &resp) == -EPERM);
    CHK(xcap_auth_parse_challenge("Digest realm=\"x\", nonce=\"n\", domain=\"a\\\"b\"", &dc) == -EBADMSG);
    CHK(xcap_auth_parse_challenge("Digest realm=\"x\", nonce=\"a\\\\b\"", &dc) == -EBADMSG);
    CHK(xcap_auth_parse_challenge("Digest realm=\"x\", nonce=\"n\", opaque=\"o\\\"p\"", &dc) == -EBADMSG);
    CHK(xcap_auth_parse_challenge("Digest realm=\"x\\\"", &dc) == -EBADMSG);
    CHK(xcap_auth_parse_challenge("Digest realm=\"x\", nonce=\"n\", algorithm=MD5;extra", &dc) == -EBADMSG);
}

static void test_ikev2_and_xfrm_codec(void)
{
    uint8_t buf[256], natt[260];
    size_t len = 0u, nlen = 0u;
    ikev2_builder_t b;
    ikev2_decoded_pkt_t pkt;
    const uint8_t sa_b[8] = {0, 0, 0, 8, 1, 1, 0, 0};
    const uint8_t n_b[4]  = {0xAAu, 0xBBu, 0xCCu, 0xDDu};
    const uint8_t unk[2]  = {1, 2};

    /* Valid IKE_SA_INIT with SA + Nonce + non-critical unknown (skipped) + Notify */
    CHK(ikev2_builder_init(&b, buf, sizeof(buf), 0x0102030405060708ULL, 0u,
                           IKEV2_EXCH_SA_INIT, IKEV2_FLAG_INITIATOR, 0u) == 0);
    CHK(ikev2_builder_add_payload(&b, IKEV2_PL_SA, false, sa_b, sizeof(sa_b)) == 0);
    CHK(ikev2_builder_add_payload(&b, IKEV2_PL_NONCE, false, n_b, sizeof(n_b)) == 0);
    CHK(ikev2_builder_add_payload(&b, 120u, false, unk, sizeof(unk)) == 0);
    CHK(ikev2_builder_add_notify(&b, false, 0u, NULL, 0u,
                                 IKEV2_N_NAT_DETECTION_SOURCE_IP, n_b, sizeof(n_b)) == 0);
    CHK(ikev2_builder_finish(&b, &len) == 0);
    CHK(ikev2_decode_packet(buf, len, &pkt) == 0);
    CHK(pkt.payload_count == 4u && pkt.skipped_unknown_count == 1u);
    CHK(pkt.payloads[3].is_notify && pkt.payloads[3].notify_type == IKEV2_N_NAT_DETECTION_SOURCE_IP);

    /* NAT-T wrap/unwrap & overlap rejection */
    CHK(ikev2_natt_wrap(buf, len, natt, sizeof(natt), &nlen) == 0 && nlen == len + 4u);
    CHK(ikev2_natt_wrap(buf, len, buf + 2u, sizeof(buf) - 2u, &nlen) == -EINVAL);
    const uint8_t *up = NULL;
    size_t ulen = 0u;
    CHK(ikev2_natt_unwrap(natt, nlen, &up, &ulen) == 0 && ulen == len && memcmp(up, buf, len) == 0);
    natt[0] = 0x11u; /* ESP SPI instead of 0x00000000 Non-ESP marker */
    CHK(ikev2_natt_unwrap(natt, nlen, &up, &ulen) == -EBADMSG);

    /* Critical bit on unknown payload -> -ENOTSUP */
    size_t unk_off = pkt.payloads[2].offset;
    buf[unk_off + 1u] = IKEV2_PAYLOAD_FLAG_CRITICAL;
    CHK(ikev2_decode_packet(buf, len, &pkt) == -ENOTSUP && pkt.unsupported_critical_type == 120u);
    buf[unk_off + 1u] = 0u;

    /* Reserved header flag / major version 3 / SPI=0 / truncation / trailing byte */
    buf[0x13u] = 0x09u;
    CHK(ikev2_decode_packet(buf, len, &pkt) == -EBADMSG);
    buf[0x13u] = IKEV2_FLAG_INITIATOR;
    buf[0x11u] = 0x30u;
    CHK(ikev2_decode_packet(buf, len, &pkt) == -EPROTONOSUPPORT);
    buf[0x11u] = IKEV2_VERSION_2_0;
    CHK(ikev2_decode_packet(buf, len - 1u, &pkt) == -EBADMSG);
    uint8_t zero_spi[28];
    memcpy(zero_spi, buf, 28u);
    memset(zero_spi, 0, 8u);
    zero_spi[0x10u] = 0u;
    zero_spi[0x1Bu] = 28u;
    CHK(ikev2_decode_packet(zero_spi, 28u, &pkt) == -EBADMSG);

    /* IKE_SA_INIT response with resp_spi == 0 allowed ONLY for single error Notify (RFC 7296 Sec 2.6) */
    CHK(ikev2_builder_init(&b, buf, sizeof(buf), 0x1111ULL, 0u,
                           IKEV2_EXCH_SA_INIT, IKEV2_FLAG_RESPONSE, 0u) == 0);
    CHK(ikev2_builder_add_notify(&b, false, 0u, NULL, 0u, IKEV2_N_COOKIE, n_b, sizeof(n_b)) == 0);
    CHK(ikev2_builder_finish(&b, &len) == 0);
    CHK(ikev2_decode_packet(buf, len, &pkt) == 0);

    /* Reject resp_spi == 0 on IKE_SA_INIT response with SA payload */
    CHK(ikev2_builder_init(&b, buf, sizeof(buf), 0x1111ULL, 0u,
                           IKEV2_EXCH_SA_INIT, IKEV2_FLAG_RESPONSE, 0u) == 0);
    CHK(ikev2_builder_add_payload(&b, IKEV2_PL_SA, false, sa_b, sizeof(sa_b)) == 0);
    CHK(ikev2_builder_finish(&b, &len) == -EINVAL);

    /* Encrypted SK payload in IKE_AUTH stops cleartext chain walk and forbids appending after */
    CHK(ikev2_builder_init(&b, buf, sizeof(buf), 0x1111ULL, 0x2222ULL,
                           IKEV2_EXCH_AUTH, IKEV2_FLAG_INITIATOR, 1u) == 0);
    CHK(ikev2_builder_add_sk(&b, IKEV2_PL_IDI, sa_b, sizeof(sa_b)) == 0);
    CHK(ikev2_builder_add_payload(&b, IKEV2_PL_NONCE, false, n_b, sizeof(n_b)) == -EINVAL);
    CHK(ikev2_builder_finish(&b, &len) == 0);
    CHK(ikev2_decode_packet(buf, len, &pkt) == 0 && pkt.has_encrypted_sk &&
        pkt.sk_inner_next_payload == IKEV2_PL_IDI);

    /* Delete payload integer overflow / mismatch guard */
    const uint8_t spis[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    CHK(ikev2_builder_init(&b, buf, sizeof(buf), 0x1111ULL, 0x2222ULL,
                           IKEV2_EXCH_INFORMATIONAL, IKEV2_FLAG_INITIATOR, 2u) == 0);
    CHK(ikev2_builder_add_delete(&b, false, 3u, 4u, 2u, spis) == 0);
    CHK(ikev2_builder_finish(&b, &len) == 0);
    CHK(ikev2_decode_packet(buf, len, &pkt) == 0 && pkt.payloads[0].is_delete &&
        pkt.payloads[0].delete_num_spis == 2u);
    buf[IKEV2_HDR_SIZE + 6u] = 0xFFu; buf[IKEV2_HDR_SIZE + 7u] = 0xFFu; /* num_spis=65535 */
    CHK(ikev2_decode_packet(buf, len, &pkt) == -EBADMSG);

    /* Empty INFORMATIONAL (28B DPD probe/response) is valid per RFC 7296 */
    CHK(ikev2_builder_init(&b, buf, sizeof(buf), 0x1111ULL, 0x2222ULL,
                           IKEV2_EXCH_INFORMATIONAL, IKEV2_FLAG_INITIATOR, 3u) == 0);
    CHK(ikev2_builder_finish(&b, &len) == 0 && len == 28u);
    CHK(ikev2_decode_packet(buf, len, &pkt) == 0 && pkt.payload_count == 0u);

    /* SK inside cleartext IKE_SA_INIT is forbidden in BOTH builder and raw wire decoder */
    CHK(ikev2_builder_init(&b, buf, sizeof(buf), 0x1111ULL, 0u,
                           IKEV2_EXCH_SA_INIT, IKEV2_FLAG_INITIATOR, 0u) == 0);
    CHK(ikev2_builder_add_sk(&b, IKEV2_PL_SA, sa_b, sizeof(sa_b)) == -EINVAL);
    uint8_t raw_sk_init[36];
    memset(raw_sk_init, 0, sizeof(raw_sk_init));
    raw_sk_init[7] = 1u; raw_sk_init[0x10u] = IKEV2_PL_SK; raw_sk_init[0x11u] = IKEV2_VERSION_2_0;
    raw_sk_init[0x12u] = IKEV2_EXCH_SA_INIT; raw_sk_init[0x13u] = IKEV2_FLAG_INITIATOR;
    raw_sk_init[0x1Bu] = 36u; raw_sk_init[28] = IKEV2_PL_SA; raw_sk_init[31] = 8u;
    CHK(ikev2_decode_packet(raw_sk_init, sizeof(raw_sk_init), &pkt) == -EBADMSG);

    /* Delete payload proto_id=1 (IKE) with non-zero spi_size rejected in BOTH builder and decoder */
    CHK(ikev2_builder_init(&b, buf, sizeof(buf), 0x1111ULL, 0x2222ULL,
                           IKEV2_EXCH_INFORMATIONAL, IKEV2_FLAG_INITIATOR, 4u) == 0);
    CHK(ikev2_builder_add_delete(&b, false, 1u, 4u, 1u, spis) == -EINVAL);
    CHK(ikev2_builder_add_notify(&b, false, 0u, spis, 4u, IKEV2_N_COOKIE, NULL, 0u) == -EINVAL);
    uint8_t raw_bad_del[40];
    memset(raw_bad_del, 0, sizeof(raw_bad_del));
    raw_bad_del[7] = 1u; raw_bad_del[15] = 2u; raw_bad_del[0x10u] = IKEV2_PL_DELETE;
    raw_bad_del[0x11u] = IKEV2_VERSION_2_0; raw_bad_del[0x12u] = IKEV2_EXCH_INFORMATIONAL;
    raw_bad_del[0x13u] = IKEV2_FLAG_INITIATOR; raw_bad_del[0x17u] = 4u; raw_bad_del[0x1Bu] = 40u;
    raw_bad_del[31] = 12u; raw_bad_del[32] = 1u; raw_bad_del[33] = 4u; raw_bad_del[35] = 1u;
    CHK(ikev2_decode_packet(raw_bad_del, sizeof(raw_bad_del), &pkt) == -EBADMSG);

    /* RFC 7383 SKF (53) fragment header bounds (1 <= frag_num <= total_frags, next_pl==0 for >1) */
    uint8_t skf[36];
    memset(skf, 0, sizeof(skf));
    skf[7] = 1u; skf[15] = 2u; skf[0x10u] = IKEV2_PL_SKF; skf[0x11u] = IKEV2_VERSION_2_0;
    skf[0x12u] = IKEV2_EXCH_AUTH; skf[0x13u] = IKEV2_FLAG_INITIATOR;
    skf[0x17u] = 1u; skf[0x1Bu] = 36u;
    skf[28] = IKEV2_PL_IDI; skf[31] = 8u;
    CHK(ikev2_decode_packet(skf, sizeof(skf), &pkt) == -EBADMSG); /* frag=0, total=0 */
    skf[33] = 5u; skf[35] = 2u;
    CHK(ikev2_decode_packet(skf, sizeof(skf), &pkt) == -EBADMSG); /* frag > total */
    skf[33] = 2u; skf[35] = 2u;
    CHK(ikev2_decode_packet(skf, sizeof(skf), &pkt) == -EBADMSG); /* frag > 1 w/ next_pl != 0 */
    skf[28] = IKEV2_PL_NONE;
    CHK(ikev2_decode_packet(skf, sizeof(skf), &pkt) == 0 && pkt.has_encrypted_sk);
    skf[28] = IKEV2_PL_IDI; skf[33] = 1u; skf[35] = 2u;
    CHK(ikev2_decode_packet(skf, sizeof(skf), &pkt) == 0 && pkt.sk_inner_next_payload == IKEV2_PL_IDI);

    /* NAT-T unwrap upper bound & ikev2_decode_header zero-on-error */
    CHK(ikev2_natt_unwrap(skf, IKEV2_NATT_MARKER_SIZE + IKEV2_MAX_MSG_LEN + 1u, &up, &ulen) == -E2BIG);
    ikev2_hdr_t bad_h;
    memset(&bad_h, 0xAA, sizeof(bad_h));
    raw_sk_init[0x11u] = 0x30u;
    CHK(ikev2_decode_header(raw_sk_init, sizeof(raw_sk_init), &bad_h) == -EPROTONOSUPPORT &&
        bad_h.init_spi == 0u);

    /* XFRM SA validation */
    wfc_xfrm_sa_desc_t sa;
    make_valid_sa(&sa);
    CHK(wfc_xfrm_sa_validate(&sa) == 0);
    memcpy(sa.remote_outer_ip, sa.local_outer_ip, 4u); /* identical outer loopback IP rejected */
    CHK(wfc_xfrm_sa_validate(&sa) == -EINVAL);
    make_valid_sa(&sa);
    sa.local_outer_ip[15] = 0x99u; /* trailing garbage after IPv4 rejected */
    CHK(wfc_xfrm_sa_validate(&sa) == -EINVAL);
    sa.local_outer_ip[15] = 0u;
    sa.integ_alg = WFC_INTEG_HMAC_SHA256_128; /* invalid with AEAD GCM */
    CHK(wfc_xfrm_sa_validate(&sa) == -EINVAL);
    sa.enc_alg = WFC_ENC_AES_CBC;
    CHK(wfc_xfrm_sa_validate(&sa) == 0);
    sa.integ_alg = WFC_INTEG_NONE_AEAD; /* invalid with CBC */
    CHK(wfc_xfrm_sa_validate(&sa) == -EINVAL);
    make_valid_sa(&sa);
    sa.spi_in = 0u; CHK(wfc_xfrm_sa_validate(&sa) == -EINVAL);
    make_valid_sa(&sa);
    sa.soft_lifetime_sec = sa.hard_lifetime_sec; CHK(wfc_xfrm_sa_validate(&sa) == -EINVAL);
    make_valid_sa(&sa);
    sa.mtu = 1279u; CHK(wfc_xfrm_sa_validate(&sa) == -EINVAL);

    /* ePDG FQDN 2-digit and 3-digit MNC + SOS */
    char fqdn[WFC_MAX_FQDN_LEN];
    CHK(wfc_build_epdg_fqdn("001", "01", false, fqdn, sizeof(fqdn)) == 0);
    CHK(strcmp(fqdn, "epdg.epc.mnc001.mcc001.pub.3gppnetwork.org") == 0);
    CHK(wfc_build_epdg_fqdn("001", "015", true, fqdn, sizeof(fqdn)) == 0);
    CHK(strcmp(fqdn, "sos.epdg.epc.mnc015.mcc001.pub.3gppnetwork.org") == 0);
    CHK(wfc_build_epdg_fqdn("01", "01", false, fqdn, sizeof(fqdn)) == -EINVAL);
    CHK(wfc_build_epdg_fqdn("001", "1a", false, fqdn, sizeof(fqdn)) == -EINVAL);
}

static void test_wfc_fsm_and_mipc_bridge(void)
{
    wfc_config_t cfg;
    wfc_config_default(&cfg);
    CHK(wfc_config_validate(&cfg) == 0);

    /* Bad hysteresis gap (< 3 dB) rejected */
    cfg.wifi_rssi_enter_dbm = -70;
    cfg.wifi_rssi_exit_dbm = -72;
    CHK(wfc_config_validate(&cfg) == -EINVAL);
    wfc_config_default(&cfg);

    /* DPD exponential backoff overflow-safe cap */
    CHK(wfc_calc_dpd_backoff_ms(2000u, 60000u, 0u) == 2000u);
    CHK(wfc_calc_dpd_backoff_ms(2000u, 60000u, 1u) == 4000u);
    CHK(wfc_calc_dpd_backoff_ms(2000u, 60000u, 4u) == 32000u);
    CHK(wfc_calc_dpd_backoff_ms(2000u, 60000u, 5u) == 60000u);
    CHK(wfc_calc_dpd_backoff_ms(2000u, 60000u, 255u) == 60000u);
    CHK(wfc_calc_dpd_backoff_ms(UINT32_MAX, UINT32_MAX, 100u) == UINT32_MAX);

    /* Full 10-state coverage + hysteresis + dwell + UINT64_MAX saturating deadline */
    wfc_fsm_t fsm;
    wfc_event_t ev;
    wfc_step_result_t res;
    wfc_xfrm_sa_desc_t sa;
    make_valid_sa(&sa);
    CHK(wfc_fsm_init(&fsm, &cfg, 100u) == 0);

    /* Monotonic backwards timestamp rejected */
    memset(&ev, 0, sizeof(ev));
    ev.type = WFC_EV_TICK; ev.now_ms = 99u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == -EINVAL);

    /* Attach direct (IDLE -> DNS_EPDG -> IKE_SA_INIT -> IKE_AUTH -> HO_WIFI_ATTACH -> REGISTERED) */
    ev.type = WFC_EV_WIFI_UPDATE; ev.now_ms = 200u; ev.flag = true; ev.signal_dbm = -60;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_DNS_EPDG);
    ev.type = WFC_EV_DNS_OK; ev.now_ms = 300u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_IKE_SA_INIT);
    /* SPI == 0 rejected */
    ev.type = WFC_EV_IKE_INIT_OK; ev.now_ms = 400u; ev.init_spi = 0u; ev.resp_spi = 2u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == -EINVAL);
    ev.init_spi = 0xAAu; ev.resp_spi = 0xBBu; ev.flag = true;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_IKE_AUTH);
    ev.type = WFC_EV_IKE_AUTH_OK; ev.now_ms = 500u; ev.xfrm_sa = &sa;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_HO_WIFI_ATTACH);
    ev.type = WFC_EV_WIFI_ATTACH_OK; ev.now_ms = 600u; ev.pdn_id = 1u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_REGISTERED);

    uint64_t dl = 0u;
    CHK(wfc_fsm_next_deadline_ms(&fsm, &dl) && dl == 20600u);

    /* Teardown near UINT64_MAX must saturate without wraparound */
    ev.type = WFC_EV_TEARDOWN_REQ; ev.now_ms = UINT64_MAX - 10u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_TEARDOWN);
    CHK(wfc_fsm_next_deadline_ms(&fsm, &dl) && dl == UINT64_MAX);
    ev.type = WFC_EV_TEARDOWN_DONE; ev.now_ms = UINT64_MAX;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_IDLE);
    wfc_fsm_destroy(&fsm);

    /* Dwell-time anti-ping-pong check */
    CHK(wfc_fsm_init(&fsm, &cfg, 1000u) == 0);
    memset(&ev, 0, sizeof(ev));
    ev.type = WFC_EV_CELL_UPDATE; ev.now_ms = 1000u; ev.flag = true; ev.signal_dbm = -95;
    ev.ims_on_cell = true; ev.cell_rat = WFC_RAT_LTE;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_WIFI_UPDATE; ev.now_ms = 1100u; ev.flag = true; ev.signal_dbm = -58;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_DNS_EPDG);
    ev.type = WFC_EV_DNS_OK; ev.now_ms = 1200u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_IKE_INIT_OK; ev.now_ms = 1300u; ev.init_spi = 1u; ev.resp_spi = 2u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_IKE_AUTH_OK; ev.now_ms = 1400u; ev.xfrm_sa = &sa;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_HO_LTE_TO_WIFI);
    ev.type = WFC_EV_HO_COMPLETE; ev.now_ms = 1500u; ev.pdn_id = 3u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_REGISTERED);
    /* Immediate poor RSSI at 2000ms (< 1500 + 5000 dwell) suppressed! */
    ev.type = WFC_EV_WIFI_UPDATE; ev.now_ms = 2000u; ev.flag = true; ev.signal_dbm = -82;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_REGISTERED);
    wfc_snapshot_t snap;
    CHK(wfc_fsm_snapshot(&fsm, &snap) == 0 && snap.ho_suppressed_dwell == 1u);
    /* After dwell expires (7000ms), exits cleanly to HO_WIFI_TO_LTE */
    ev.now_ms = 7000u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_HO_WIFI_TO_LTE);
    wfc_fsm_destroy(&fsm);

    /* MIPC WFC_* 4 message families round-trip (REQ + IND with txid=0xFFFF) */
    uint8_t m[256];
    size_t ml = 0u;
    mipc_wire_hdr_t mh;

    wfc_mipc_reg_msg_t r_in, r_out;
    memset(&r_in, 0, sizeof(r_in));
    r_in.state = WFC_STATE_REGISTERED; r_in.registered = true; r_in.rat = WFC_RAT_IWLAN;
    r_in.natt_enabled = true; r_in.init_spi = 0x1122334455667788ULL; r_in.resp_spi = 0xAABBCCDDEEFF0011ULL;
    (void)modem_copy_str(r_in.epdg_fqdn, sizeof(r_in.epdg_fqdn), "epdg.epc.mnc001.mcc001.pub.3gppnetwork.org");
    CHK(wfc_mipc_encode_reg_notify(1u, 42u, false, &r_in, m, sizeof(m), &ml) == 0);
    CHK((ml & 7u) == 0u);
    CHK(wfc_mipc_decode_reg_notify(m, ml, &r_out, &mh) == 0);
    CHK(mh.sim_ps_id == 1u && mh.txid == 42u && r_out.init_spi == r_in.init_spi &&
        strcmp(r_out.epdg_fqdn, r_in.epdg_fqdn) == 0);

    wfc_mipc_ho_msg_t h_in = { WFC_HO_DIR_WIFI_TO_LTE, 5u, 7u, -81, -96 }, h_out;
    CHK(wfc_mipc_encode_handover(0u, 9u, true, &h_in, m, sizeof(m), &ml) == 0);
    CHK(wfc_mipc_decode_handover(m, ml, &h_out, &mh) == 0);
    CHK(mh.txid == MIPC_TXID_UNSOL && h_out.rssi_dbm == -81 && h_out.rsrp_dbm == -96);

    wfc_mipc_pdn_msg_t p_in, p_out;
    memset(&p_in, 0, sizeof(p_in));
    p_in.pdn_id = 3u; p_in.active = true; p_in.family = WFC_AF_IPV6; p_in.prefix_len = 64u;
    p_in.emergency = true; p_in.mtu = 1400u; p_in.inner_ip[0] = 0x20u; p_in.inner_ip[15] = 0x09u;
    (void)modem_copy_str(p_in.apn, sizeof(p_in.apn), "sos");
    CHK(wfc_mipc_encode_pdn_state(0u, 10u, false, &p_in, m, sizeof(m), &ml) == 0);
    CHK(wfc_mipc_decode_pdn_state(m, ml, &p_out, &mh) == 0);
    CHK(p_out.emergency && p_out.mtu == 1400u && strcmp(p_out.apn, "sos") == 0 &&
        p_out.inner_ip[15] == 0x09u);

    wfc_mipc_keepalive_msg_t k_in = { 99u, WFC_STATE_REGISTERED, true, 20000u }, k_out;
    CHK(wfc_mipc_encode_keepalive(0u, 11u, true, &k_in, m, sizeof(m), &ml) == 0);
    CHK(wfc_mipc_decode_keepalive(m, ml, &k_out, &mh) == 0);
    CHK(k_out.seq == 99u && k_out.interval_ms == 20000u && mh.msg_id == MIPC_WFC_HEARTBEAT_IND);
    /* Wi-Fi drop during DPD_RECOVERY must immediately hand over to LTE (not stall) */
    CHK(wfc_fsm_init(&fsm, &cfg, 1000u) == 0);
    memset(&ev, 0, sizeof(ev));
    ev.type = WFC_EV_CELL_UPDATE; ev.now_ms = 1000u; ev.flag = true; ev.signal_dbm = -95;
    ev.ims_on_cell = false; ev.cell_rat = WFC_RAT_LTE;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_WIFI_UPDATE; ev.now_ms = 1100u; ev.flag = true; ev.signal_dbm = -60;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_DNS_OK; ev.now_ms = 1200u; CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_IKE_INIT_OK; ev.now_ms = 1300u; ev.init_spi = 1u; ev.resp_spi = 2u; ev.flag = true;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_IKE_AUTH_OK; ev.now_ms = 1400u; ev.xfrm_sa = &sa;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_WIFI_ATTACH_OK; ev.now_ms = 1500u; ev.pdn_id = 1u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_REGISTERED);
    /* Single big tick firing both keepalive and DPD clears next_keepalive_ms */
    ev.type = WFC_EV_TICK; ev.now_ms = 35000u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_DPD_RECOVERY);
    CHK(wfc_fsm_next_deadline_ms(&fsm, &dl) && dl == 37000u);
    /* Wi-Fi drops during DPD_RECOVERY -> immediate HO_WIFI_TO_LTE */
    ev.type = WFC_EV_WIFI_UPDATE; ev.now_ms = 35100u; ev.flag = false;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_HO_WIFI_TO_LTE);
    wfc_fsm_destroy(&fsm);

    /* Reject contradictory PDN msg_id vs active flag & bad sim_ps_id */
    uint8_t bad_m[256];
    size_t bad_ml = 0u;
    wfc_mipc_pdn_msg_t pm_bad;
    memset(&pm_bad, 0, sizeof(pm_bad));
    pm_bad.pdn_id = 1u; pm_bad.active = false;
    CHK(wfc_mipc_encode_pdn_state(0u, 5u, false, &pm_bad, bad_m, sizeof(bad_m), &bad_ml) == 0);
    modem_put_le16(bad_m + 0x0Au, MIPC_WFC_PDN_ACT_REQ); /* ACT_REQ with active=0 */
    CHK(wfc_mipc_decode_pdn_state(bad_m, bad_ml, &p_out, NULL) == -EBADMSG);
    bad_m[0x08u] = 2u; /* invalid sim_ps_id >= 2 */
    modem_put_le16(bad_m + 0x0Au, MIPC_WFC_PDN_DEACT_REQ);
    CHK(wfc_mipc_decode_pdn_state(bad_m, bad_ml, &p_out, NULL) == -EBADMSG);

    CHK(strcmp(wfc_mipc_msg_id_name(MIPC_WFC_HEARTBEAT_IND), "WFC_HEARTBEAT_IND") == 0);
    CHK(strcmp(mipc_msg_id_name(0x0B05u), "WFC_REQ") == 0); /* preserve U-4a compatibility */

    /* Round 2 adversarial FSM & MIPC regressions */
    /* 1. Rejected event must NOT advance last_now_ms (no UINT64_MAX DoS poison) */
    wfc_config_default(&cfg);
    CHK(wfc_fsm_init(&fsm, &cfg, 1000u) == 0);
    memset(&ev, 0, sizeof(ev));
    ev.type = (wfc_event_type_t)999; ev.now_ms = UINT64_MAX;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == -EINVAL);
    ev.type = WFC_EV_TICK; ev.now_ms = 2000u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    wfc_fsm_destroy(&fsm);

    /* 2. CELLULAR_PREFERRED: strong cell (-80) overrides Wi-Fi deadband (-70) */
    wfc_config_default(&cfg); cfg.mode = WFC_MODE_CELLULAR_PREFERRED; cfg.ho_dwell_ms = 0u;
    CHK(wfc_fsm_init(&fsm, &cfg, 1000u) == 0);
    memset(&ev, 0, sizeof(ev));
    ev.type = WFC_EV_CELL_UPDATE; ev.now_ms = 1000u; ev.flag = true; ev.signal_dbm = -115; ev.cell_rat = WFC_RAT_LTE;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_WIFI_UPDATE; ev.now_ms = 1100u; ev.flag = true; ev.signal_dbm = -60;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_DNS_OK; ev.now_ms = 1200u; CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_IKE_INIT_OK; ev.now_ms = 1300u; ev.init_spi = 1u; ev.resp_spi = 2u; CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_IKE_AUTH_OK; ev.now_ms = 1400u; CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_WIFI_ATTACH_OK; ev.now_ms = 1500u; CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_WIFI_UPDATE; ev.now_ms = 2000u; ev.flag = true; ev.signal_dbm = -70;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_REGISTERED);
    ev.type = WFC_EV_CELL_UPDATE; ev.now_ms = 2100u; ev.flag = true; ev.signal_dbm = -80; ev.cell_rat = WFC_RAT_LTE;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_HO_WIFI_TO_LTE);
    wfc_fsm_destroy(&fsm);

    /* 3. Emergency ePDG: no ping-pong at exact -75 dBm; idempotent TEARDOWN; tear down sos tunnel on END */
    wfc_config_default(&cfg); cfg.wfc_enabled = true; cfg.mode = WFC_MODE_CELLULAR_PREFERRED;
    CHK(wfc_fsm_init(&fsm, &cfg, 1000u) == 0);
    memset(&ev, 0, sizeof(ev));
    ev.type = WFC_EV_WIFI_UPDATE; ev.now_ms = 1000u; ev.flag = true; ev.signal_dbm = -75;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_EMERGENCY_START; ev.now_ms = 1100u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_IDLE);
    ev.type = WFC_EV_WIFI_UPDATE; ev.now_ms = 1200u; ev.flag = true; ev.signal_dbm = -74;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_DNS_EPDG && res.emergency_epdg);
    ev.type = WFC_EV_DNS_OK; ev.now_ms = 1300u; CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_IKE_INIT_OK; ev.now_ms = 1400u; ev.init_spi = 1u; ev.resp_spi = 2u; CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_IKE_AUTH_OK; ev.now_ms = 1500u; CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_WIFI_ATTACH_OK; ev.now_ms = 1600u; CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    /* Staying at -74 stays REGISTERED; EMERGENCY_END tears down sos.epdg.epc tunnel */
    ev.type = WFC_EV_WIFI_UPDATE; ev.now_ms = 1700u; ev.flag = true; ev.signal_dbm = -74;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_REGISTERED);
    ev.type = WFC_EV_EMERGENCY_END; ev.now_ms = 2000u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_TEARDOWN &&
        (res.actions & WFC_ACT_SEND_IKE_DELETE) != 0u);
    /* Duplicate TEARDOWN_REQ / EMERGENCY_END during TEARDOWN must not re-send IKE_DELETE or extend deadline */
    ev.type = WFC_EV_TEARDOWN_REQ; ev.now_ms = 5000u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.actions == WFC_ACT_NONE);
    CHK(wfc_fsm_next_deadline_ms(&fsm, &dl) && dl == 12000u);
    ev.type = WFC_EV_EMERGENCY_END; ev.now_ms = 6000u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.actions == WFC_ACT_NONE);
    CHK(wfc_fsm_next_deadline_ms(&fsm, &dl) && dl == 12000u);
    wfc_fsm_destroy(&fsm);

    /* 4. IKEv2 Message ID UINT32_MAX guard in DPD (RFC 7296 Sec. 2.2) */
    wfc_config_default(&cfg);
    CHK(wfc_fsm_init(&fsm, &cfg, 1000u) == 0);
    memset(&ev, 0, sizeof(ev));
    ev.type = WFC_EV_WIFI_UPDATE; ev.now_ms = 1000u; ev.flag = true; ev.signal_dbm = -58; CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_DNS_OK; ev.now_ms = 1100u; CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_IKE_INIT_OK; ev.now_ms = 1200u; ev.init_spi = 1u; ev.resp_spi = 2u; CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_IKE_AUTH_OK; ev.now_ms = 1300u; CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    ev.type = WFC_EV_WIFI_ATTACH_OK; ev.now_ms = 1400u; CHK(wfc_fsm_step(&fsm, &ev, &res) == 0);
    fsm.st.ike_msg_id = UINT32_MAX;
    ev.type = WFC_EV_DPD_TRIGGER; ev.now_ms = 5000u;
    CHK(wfc_fsm_step(&fsm, &ev, &res) == 0 && res.new_state == WFC_STATE_TEARDOWN &&
        fsm.st.ike_msg_id == UINT32_MAX);
    wfc_fsm_destroy(&fsm);

    /* 5. wfc_fsm_init overlap & MIPC encode symmetry */
    CHK(wfc_fsm_init(&fsm, &fsm.cfg, 0u) == -EINVAL);
    (void)modem_copy_str(r_in.epdg_fqdn, sizeof(r_in.epdg_fqdn), "bad\r\nfqdn");
    CHK(wfc_mipc_encode_reg_notify(0u, 1u, false, &r_in, m, sizeof(m), &ml) == -EINVAL);
    (void)modem_copy_str(r_in.epdg_fqdn, sizeof(r_in.epdg_fqdn), "epdg.example.invalid");
    CHK(wfc_mipc_encode_reg_notify(0u, MIPC_TXID_UNSOL, false, &r_in, m, sizeof(m), &ml) == -EINVAL);
    CHK(wfc_mipc_encode_handover(0u, MIPC_TXID_UNSOL, false, &h_in, m, sizeof(m), &ml) == -EINVAL);
    CHK(wfc_mipc_encode_keepalive(0u, MIPC_TXID_UNSOL, false, &k_in, m, sizeof(m), &ml) == -EINVAL);
    memset(&pm_bad, 0, sizeof(pm_bad));
    pm_bad.active = true; pm_bad.family = WFC_AF_IPV4; pm_bad.prefix_len = 32u; pm_bad.mtu = 1380u;
    CHK(wfc_mipc_encode_pdn_state(0u, 1u, false, &pm_bad, m, sizeof(m), &ml) == -EINVAL); /* all-zero IP */
    pm_bad.inner_ip[0] = 10u; pm_bad.inner_ip[15] = 1u; /* trailing garbage after IPv4 */
    CHK(wfc_mipc_encode_pdn_state(0u, 1u, false, &pm_bad, m, sizeof(m), &ml) == -EINVAL);
    pm_bad.inner_ip[15] = 0u;
    (void)modem_copy_str(pm_bad.apn, sizeof(pm_bad.apn), "bad apn");
    CHK(wfc_mipc_encode_pdn_state(0u, 1u, false, &pm_bad, m, sizeof(m), &ml) == -EINVAL);
}

/* =========================================================================
 * Multi-threaded TSan concurrency stress
 * ========================================================================= */

typedef struct {
    wfc_fsm_t *fsm;
    uint32_t   tid;
    uint32_t   ok_steps;
} tsan_worker_arg_t;

static void *tsan_worker(void *arg)
{
    tsan_worker_arg_t *wa = (tsan_worker_arg_t *)arg;
    uint64_t rng = 0x123456789ABCDEF0ULL ^ ((uint64_t)wa->tid * 0x517cc1b727220a95ULL);
    wfc_snapshot_t snap;
    uint64_t dl = 0u;

    for (uint32_t i = 0u; i < 400u; i++) {
        wfc_event_t ev;
        wfc_step_result_t res;
        memset(&ev, 0, sizeof(ev));
        (void)wfc_fsm_snapshot(wa->fsm, &snap);
        ev.now_ms = snap.last_now_ms + (sm64_next(&rng) % 5u);
        uint32_t pick = (uint32_t)(sm64_next(&rng) % 14u);
        switch (pick) {
        case 0u: ev.type = WFC_EV_WIFI_UPDATE; ev.flag = (sm64_next(&rng) & 1u) != 0u;
                 ev.signal_dbm = (int16_t)(-95 + (int)(sm64_next(&rng) % 50u)); break;
        case 1u: ev.type = WFC_EV_CELL_UPDATE; ev.flag = (sm64_next(&rng) & 1u) != 0u;
                 ev.signal_dbm = (int16_t)(-125 + (int)(sm64_next(&rng) % 45u));
                 ev.ims_on_cell = (sm64_next(&rng) & 1u) != 0u; ev.cell_rat = WFC_RAT_LTE; break;
        case 2u: ev.type = WFC_EV_DNS_OK; break;
        case 3u: ev.type = WFC_EV_IKE_INIT_OK; ev.init_spi = 1u + wa->tid; ev.resp_spi = 10u + i;
                 ev.flag = true; break;
        case 4u: ev.type = WFC_EV_IKE_AUTH_OK; break;
        case 5u: ev.type = WFC_EV_WIFI_ATTACH_OK; ev.pdn_id = (uint8_t)(i & 7u); break;
        case 6u: ev.type = WFC_EV_HO_COMPLETE; ev.pdn_id = 2u; break;
        case 7u: ev.type = WFC_EV_DPD_TRIGGER; break;
        case 8u: ev.type = WFC_EV_DPD_RSP; break;
        case 9u: ev.type = WFC_EV_EMERGENCY_START; break;
        case 10u: ev.type = WFC_EV_EMERGENCY_END; break;
        case 11u: ev.type = WFC_EV_TEARDOWN_REQ; break;
        case 12u: ev.type = WFC_EV_TEARDOWN_DONE; break;
        default: ev.type = WFC_EV_TICK; break;
        }
        if (wfc_fsm_step(wa->fsm, &ev, &res) == 0) {
            wa->ok_steps++;
        }
        (void)wfc_fsm_next_deadline_ms(wa->fsm, &dl);
    }
    return NULL;
}

static void test_tsan_concurrency(void)
{
    wfc_config_t cfg;
    wfc_config_default(&cfg);
    wfc_fsm_t fsm;
    CHK(wfc_fsm_init(&fsm, &cfg, 1000u) == 0);

    pthread_t th[4];
    tsan_worker_arg_t args[4];
    for (uint32_t i = 0u; i < 4u; i++) {
        args[i].fsm = &fsm;
        args[i].tid = i;
        args[i].ok_steps = 0u;
        CHK(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
    }
    uint32_t total_ok = 0u;
    for (uint32_t i = 0u; i < 4u; i++) {
        (void)pthread_join(th[i], NULL);
        total_ok += args[i].ok_steps;
    }
    CHK(total_ok > 0u);
    wfc_snapshot_t snap;
    CHK(wfc_fsm_snapshot(&fsm, &snap) == 0 && snap.state <= WFC_STATE_TEARDOWN);
    wfc_fsm_destroy(&fsm);
}

/* =========================================================================
 * 20,000-round deterministic cross-parser & FSM fuzz harness
 * ========================================================================= */

static void test_fuzz_20000(void)
{
    static const char kXmlToks[] = "<>/?!=-\"'&;#simservcdivabnxy0123456789: \t\r\n";
    uint64_t rng = 0xD11020261204004CULL;
    xcap_simservs_t *doc = (xcap_simservs_t *)calloc(1u, sizeof(*doc));
    xcap_simservs_t *rt  = (xcap_simservs_t *)calloc(1u, sizeof(*rt));
    char *rebuilt = (char *)malloc(XCAP_MAX_XML_BYTES + 1u);
    CHK(doc && rt && rebuilt);
    if (!doc || !rt || !rebuilt) {
        free(doc); free(rt); free(rebuilt);
        return;
    }

    wfc_config_t cfg;
    wfc_config_default(&cfg);
    wfc_fsm_t fsm;
    CHK(wfc_fsm_init(&fsm, &cfg, 0u) == 0);
    uint64_t fnow = 0u;

    uint8_t raw[300];
    char sbuf[300];

    for (uint32_t r = 0u; r < FUZZ_ROUNDS; r++) {
        uint32_t mode = r % 6u;
        size_t n = (size_t)(sm64_next(&rng) % 256u);

        if (mode == 0u) {
            /* Semi-structured & raw XML fuzz + round-trip invariant when accepted */
            if ((r & 1u) == 0u) {
                for (size_t i = 0u; i < n; i++) {
                    sbuf[i] = kXmlToks[sm64_next(&rng) % (sizeof(kXmlToks) - 1u)];
                }
            } else {
                for (size_t i = 0u; i < n; i++) {
                    sbuf[i] = (char)(sm64_next(&rng) & 0xFFu);
                }
            }
            if (xcap_simservs_parse(sbuf, n, doc) == 0) {
                size_t rl = 0u;
                CHK(doc->max_depth_seen <= XCAP_MAX_DEPTH);
                CHK(doc->parsed_node_count <= XCAP_MAX_NODES);
                CHK(xcap_simservs_build(doc, rebuilt, XCAP_MAX_XML_BYTES + 1u, &rl) == 0);
                CHK(xcap_simservs_parse(rebuilt, rl, rt) == 0);
                CHK(xcap_simservs_equal(doc, rt));
            }
        } else if (mode == 1u) {
            /* XCAP URI fuzz (incl. percent encodings) */
            const char *pfx = "https://xcap.example.invalid/";
            size_t pl = strlen(pfx);
            memcpy(sbuf, pfx, pl);
            for (size_t i = pl; i < pl + (n % 120u); i++) {
                uint64_t v = sm64_next(&rng);
                sbuf[i] = (v % 7u == 0u) ? '%' : (char)(0x20u + (v % 0x5Fu));
            }
            size_t tl = pl + (n % 120u);
            xcap_uri_t u;
            if (xcap_uri_parse(sbuf, tl, &u) == 0) {
                char outu[XCAP_MAX_URI_LEN];
                CHK(xcap_uri_build(&u, outu, sizeof(outu), NULL) == 0);
            }
        } else if (mode == 2u) {
            /* HTTP Digest challenge & response header fuzz */
            for (size_t i = 0u; i < n; i++) {
                sbuf[i] = (char)(sm64_next(&rng) & 0x7Fu);
            }
            sbuf[n] = '\0';
            xcap_digest_challenge_t dc;
            (void)xcap_auth_parse_challenge(sbuf, &dc);
            xcap_http_resp_t hr;
            (void)xcap_http_parse_response_hdrs(sbuf, n, &hr);
        } else if (mode == 3u) {
            /* RFC 7296 IKEv2 wire fuzz (including targeted valid-length headers) */
            for (size_t i = 0u; i < n; i++) {
                raw[i] = (uint8_t)(sm64_next(&rng) & 0xFFu);
            }
            if (n >= IKEV2_HDR_SIZE && (sm64_next(&rng) & 1u) == 0u) {
                raw[0x11u] = IKEV2_VERSION_2_0;
                raw[0x12u] = (uint8_t)(34u + (sm64_next(&rng) % 4u));
                raw[0x13u] = (uint8_t)(raw[0x13u] & IKEV2_FLAG_VALID_MASK);
                raw[0x18u] = 0u; raw[0x19u] = 0u;
                raw[0x1Au] = (uint8_t)((n >> 8) & 0xFFu);
                raw[0x1Bu] = (uint8_t)(n & 0xFFu);
            }
            ikev2_decoded_pkt_t pkt;
            int rc = ikev2_decode_packet(raw, n, &pkt);
            if (rc == 0) {
                CHK(pkt.hdr.length == n && pkt.hdr.init_spi != 0u &&
                    pkt.payload_count <= IKEV2_MAX_PAYLOADS);
            }
        } else if (mode == 4u) {
            /* MIPC WFC_* TLV fuzz */
            for (size_t i = 0u; i < n; i++) {
                raw[i] = (uint8_t)(sm64_next(&rng) & 0xFFu);
            }
            if (n >= MIPC_HDR_SIZE && (sm64_next(&rng) & 1u) == 0u) {
                modem_put_le32(raw, MIPC_MAGIC);
                modem_put_le16(raw + 0x0Au, (uint16_t)(0x0B02u + (sm64_next(&rng) % 6u)));
                modem_put_le16(raw + 0x0Eu, (uint16_t)(n - MIPC_HDR_SIZE));
            }
            wfc_mipc_reg_msg_t rm;
            wfc_mipc_ho_msg_t hm;
            wfc_mipc_pdn_msg_t pm;
            wfc_mipc_keepalive_msg_t km;
            (void)wfc_mipc_decode_reg_notify(raw, n, &rm, NULL);
            (void)wfc_mipc_decode_handover(raw, n, &hm, NULL);
            (void)wfc_mipc_decode_pdn_state(raw, n, &pm, NULL);
            (void)wfc_mipc_decode_keepalive(raw, n, &km, NULL);
        } else {
            /* VoWiFi FSM random event + near-overflow timestamp jumps */
            wfc_event_t ev;
            wfc_step_result_t res;
            memset(&ev, 0, sizeof(ev));
            uint64_t step_dt = sm64_next(&rng) % 65000u;
            if (fnow <= UINT64_MAX - step_dt) {
                fnow += step_dt;
            }
            ev.now_ms = fnow;
            ev.type = (wfc_event_type_t)(1u + (sm64_next(&rng) % 21u));
            ev.flag = (sm64_next(&rng) & 1u) != 0u;
            ev.ims_on_cell = (sm64_next(&rng) & 1u) != 0u;
            ev.signal_dbm = (int16_t)(-130 + (int)(sm64_next(&rng) % 100u));
            ev.cell_rat = (wfc_rat_t)(sm64_next(&rng) % 4u);
            ev.init_spi = sm64_next(&rng);
            ev.resp_spi = sm64_next(&rng);
            ev.pdn_id = (uint8_t)(sm64_next(&rng) & 0x0Fu);
            (void)wfc_fsm_step(&fsm, &ev, &res);
            CHK(res.new_state <= WFC_STATE_TEARDOWN);
        }
    }

    wfc_fsm_destroy(&fsm);
    free(doc);
    free(rt);
    free(rebuilt);
}

int main(void)
{
    test_static_layout_and_hashes();
    test_xcap_simservs_full_roundtrip();
    test_xcap_xml_security_and_bombs();
    test_xcap_uri_auth_etag_http();
    test_ikev2_and_xfrm_codec();
    test_wfc_fsm_and_mipc_bridge();
    test_tsan_concurrency();
    test_fuzz_20000();

    if (g_fails != 0ul) {
        fprintf(stderr, "WFC_XCAP_UNIT_SUITE_FAIL checks=%lu fails=%lu fuzz_rounds=%u\n",
                g_checks, g_fails, FUZZ_ROUNDS);
        return 1;
    }
    printf("WFC_XCAP_UNIT_SUITE_PASS checks=%lu fuzz_rounds=%u\n", g_checks, FUZZ_ROUNDS);
    return 0;
}
