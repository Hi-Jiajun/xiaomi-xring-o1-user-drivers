/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * xcap_proto.h - Independent RFC 4825 / 3GPP TS 24.623 XCAP supplementary
 * services engine (simservs XML parser/builder, XCAP URI codec, RFC 7616/2617
 * HTTP Digest + 3GPP TS 33.222 GBA-U auth state machine, RFC 7232 ETag lock).
 *
 * Strictly GPL-2.0-only standalone C11 module inside modem-gpl2/ (mere
 * aggregation; compiled into standalone executables only, zero .so/.a).
 * Zero external XML library dependencies; zero hardcoded credentials/keys.
 */
#ifndef XRING_MODEM_XCAP_PROTO_H
#define XRING_MODEM_XCAP_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Hard DoS / bomb / buffer safety limits */
#define XCAP_MAX_XML_BYTES          65536u
#define XCAP_MAX_DEPTH              16u
#define XCAP_MAX_NODES              256u
#define XCAP_MAX_ATTRS_PER_TAG      16u
#define XCAP_MAX_TAG_NAME_LEN       96u
#define XCAP_MAX_ATTR_NAME_LEN      64u
#define XCAP_MAX_ATTR_VAL_LEN       256u
#define XCAP_MAX_TEXT_LEN           256u

#define XCAP_MAX_URI_LEN            1024u
#define XCAP_MAX_HOST_LEN           256u
#define XCAP_MAX_PREFIX_LEN         128u
#define XCAP_MAX_AUID_LEN           64u
#define XCAP_MAX_XUI_LEN            256u
#define XCAP_MAX_DOC_LEN            64u
#define XCAP_MAX_NODE_SEL_LEN       256u
#define XCAP_MAX_NS_BIND_LEN        128u

#define XCAP_MAX_RULE_ID_LEN        64u
#define XCAP_MAX_TARGET_LEN         128u
#define XCAP_MAX_BARRING_RULES      16u

#define XCAP_MAX_ETAG_LEN           128u
#define XCAP_MAX_AUTH_FIELD_LEN     160u
#define XCAP_MAX_HTTP_HDR_BYTES     4096u
#define XCAP_MAX_STALE_RETRIES      2u

#define XCAP_NO_REPLY_TIMER_MIN     5u
#define XCAP_NO_REPLY_TIMER_MAX     180u
#define XCAP_NO_REPLY_TIMER_DEFAULT 20u

#define XCAP_NS_SIMSERVS            "http://uri.etsi.org/ngn/params/xml/simservs/xcap"
#define XCAP_NS_COMMON_POLICY       "urn:ietf:params:xml:ns:common-policy"
#define XCAP_AUID_SIMSERVS          "simservs.ngn.etsi.org"
#define XCAP_MIME_SIMSERVS          "application/simservs+xml; charset=utf-8"

typedef enum {
    XCAP_MEDIA_ALL   = 0,
    XCAP_MEDIA_AUDIO = 1,
    XCAP_MEDIA_VIDEO = 2
} xcap_media_t;

typedef enum {
    XCAP_BEHAVIOUR_UNSPECIFIED    = 0,
    XCAP_BEHAVIOUR_RESTRICTED     = 1,
    XCAP_BEHAVIOUR_NOT_RESTRICTED = 2
} xcap_default_behaviour_t;

typedef enum {
    XCAP_CDIV_CFU   = 0, /* Unconditional (empty conditions) */
    XCAP_CDIV_CFB   = 1, /* Busy (<busy/>) */
    XCAP_CDIV_CFNRY = 2, /* No Reply (<no-answer/>) */
    XCAP_CDIV_CFNRC = 3, /* Not Reachable (<not-reachable/>) */
    XCAP_CDIV_COUNT = 4
} xcap_cdiv_kind_t;

typedef struct {
    bool         present;
    bool         active; /* true unless <rule-deactivated/> is present */
    char         id[XCAP_MAX_RULE_ID_LEN];
    char         target[XCAP_MAX_TARGET_LEN];
    xcap_media_t media;
    bool         has_notify_caller;
    bool         notify_caller;
    bool         has_notify_served_user;
    bool         notify_served_user;
    bool         has_reveal_id_to_caller;
    bool         reveal_id_to_caller;
} xcap_cdiv_rule_t;

typedef struct {
    bool             present;
    bool             active;
    bool             has_no_reply_timer;
    uint16_t         no_reply_timer_sec;
    xcap_cdiv_rule_t rules[XCAP_CDIV_COUNT];
} xcap_cdiv_t;

typedef struct {
    bool present;
    bool active;
} xcap_bool_service_t;

typedef struct {
    bool                     present;
    bool                     active;
    xcap_default_behaviour_t default_behaviour;
} xcap_id_restriction_t;

typedef struct {
    char id[XCAP_MAX_RULE_ID_LEN];
    bool active; /* false when <rule-deactivated/> is present */
    bool allow;  /* <allow>false</allow> bars the call */
    bool cond_anonymous;
    bool cond_roaming;
    bool cond_international;
    bool cond_international_ex_hc;
    bool has_identity;
    char identity[XCAP_MAX_TARGET_LEN];
    xcap_media_t media;
} xcap_barring_rule_t;

typedef struct {
    bool                present;
    bool                active;
    size_t              rule_count;
    xcap_barring_rule_t rules[XCAP_MAX_BARRING_RULES];
} xcap_barring_t;

typedef struct {
    xcap_cdiv_t           cdiv; /* CDIV: CFU/CFB/CFNRy/CFNRc (TS 24.604) */
    xcap_bool_service_t   cw;   /* Communication Waiting (TS 24.615) */
    xcap_bool_service_t   oip;  /* Originating ID Presentation (TS 24.607) */
    xcap_id_restriction_t oir;  /* Originating ID Restriction (TS 24.607) */
    xcap_bool_service_t   tip;  /* Terminating ID Presentation (TS 24.608) */
    xcap_id_restriction_t tir;  /* Terminating ID Restriction (TS 24.608) */
    xcap_barring_t        icb;  /* Incoming Comm. Barring (TS 24.611) */
    xcap_barring_t        ocb;  /* Outgoing Comm. Barring (TS 24.611) */
    uint32_t              parsed_node_count;
    uint32_t              max_depth_seen;
} xcap_simservs_t;

/* RFC 4825 XCAP URI */
typedef enum {
    XCAP_SCHEME_HTTP  = 0,
    XCAP_SCHEME_HTTPS = 1
} xcap_scheme_t;

typedef struct {
    xcap_scheme_t scheme;
    char          host[XCAP_MAX_HOST_LEN];
    uint16_t      port; /* 0 = omit / scheme default */
    char          root_prefix[XCAP_MAX_PREFIX_LEN]; /* optional, no leading/trailing '/' */
    char          auid[XCAP_MAX_AUID_LEN];
    bool          is_global; /* false => users/<xui>, true => global */
    char          xui[XCAP_MAX_XUI_LEN]; /* decoded logical XUI */
    char          document[XCAP_MAX_DOC_LEN];
    char          node_selector[XCAP_MAX_NODE_SEL_LEN]; /* optional after ~~/ */
    char          ns_bindings[XCAP_MAX_NS_BIND_LEN];    /* optional query after ? */
} xcap_uri_t;

/* HTTP Digest (RFC 7616 / RFC 2617) + 3GPP TS 33.222 GBA-U auth state machine */
typedef enum {
    XCAP_AUTH_ALG_UNKNOWN     = 0,
    XCAP_AUTH_ALG_MD5         = 1,
    XCAP_AUTH_ALG_MD5_SESS    = 2,
    XCAP_AUTH_ALG_SHA256      = 3,
    XCAP_AUTH_ALG_SHA256_SESS = 4,
    XCAP_AUTH_ALG_AKAV1_MD5   = 5
} xcap_auth_alg_t;

typedef enum {
    XCAP_AUTH_STATE_INIT          = 0,
    XCAP_AUTH_STATE_CHALLENGED    = 1,
    XCAP_AUTH_STATE_AUTHENTICATED = 2,
    XCAP_AUTH_STATE_STALE_RETRY   = 3,
    XCAP_AUTH_STATE_FAILED        = 4
} xcap_auth_state_t;

typedef enum {
    XCAP_AUTH_MODE_DIGEST = 0,
    XCAP_AUTH_MODE_GBA_U  = 1 /* 3GPP TS 33.222: user=B-TID, secret=Ks_int_NAF */
} xcap_auth_mode_t;

typedef struct {
    char            realm[XCAP_MAX_AUTH_FIELD_LEN];
    char            nonce[XCAP_MAX_AUTH_FIELD_LEN];
    char            opaque[XCAP_MAX_AUTH_FIELD_LEN];
    char            domain[XCAP_MAX_AUTH_FIELD_LEN];
    bool            has_opaque;
    bool            has_qop_auth;
    bool            qop_present;
    bool            stale;
    xcap_auth_alg_t algorithm;
} xcap_digest_challenge_t;

typedef struct {
    xcap_auth_state_t       state;
    xcap_auth_mode_t        mode;
    xcap_digest_challenge_t challenge;
    uint32_t                nc; /* monotonic nonce count (stops before wrap) */
    uint32_t                stale_retries;
    uint32_t                max_stale_retries;
    /* Last request hash components retained for rspauth check, wiped on clear */
    char                    last_ha1_hex[65];
    char                    last_cnonce[XCAP_MAX_AUTH_FIELD_LEN];
    char                    sess_cnonce[XCAP_MAX_AUTH_FIELD_LEN];
    char                    last_uri[XCAP_MAX_URI_LEN];
    uint32_t                last_nc;
    bool                    has_last_tx;
    bool                    has_sess_cnonce;
} xcap_auth_ctx_t;

/* RFC 7232 ETag optimistic lock state */
typedef enum {
    XCAP_COND_NONE          = 0,
    XCAP_COND_IF_MATCH      = 1,
    XCAP_COND_IF_NONE_MATCH = 2
} xcap_etag_cond_t;

typedef struct {
    bool     has_etag;
    bool     is_weak;
    bool     conflict; /* set on HTTP 412 Precondition Failed */
    uint32_t generation;
    char     etag[XCAP_MAX_ETAG_LEN];
} xcap_etag_state_t;

typedef enum {
    XCAP_HTTP_GET    = 0,
    XCAP_HTTP_PUT    = 1,
    XCAP_HTTP_DELETE = 2
} xcap_http_method_t;

typedef struct {
    xcap_http_method_t method;
    const xcap_uri_t  *uri;
    const char        *user_agent;        /* optional */
    const char        *intended_identity; /* optional X-3GPP-Intended-Identity */
    xcap_etag_cond_t   etag_cond;
    const char        *etag_value;        /* required when etag_cond != NONE */
    const char        *authorization_hdr; /* optional value after "Authorization: " */
    const char        *content_type;      /* optional override for PUT */
    size_t             body_len;          /* must be 0 for GET/DELETE */
    bool               gba_u_token;       /* append " 3gpp-gba-uicc" product token to User-Agent */
} xcap_http_req_t;

typedef struct {
    uint16_t status_code;
    bool     has_etag;
    char     etag[XCAP_MAX_ETAG_LEN];
    bool     has_www_authenticate;
    char     www_authenticate[XCAP_MAX_HTTP_HDR_BYTES / 4u];
    bool     has_auth_info;
    char     auth_info[XCAP_MAX_HTTP_HDR_BYTES / 4u];
    bool     has_content_length;
    uint64_t content_length;
    bool     has_transfer_encoding;
    bool     has_retry_after;
    uint32_t retry_after_sec;
    bool     has_content_type;
    char     content_type[XCAP_MAX_AUTH_FIELD_LEN];
    size_t   header_bytes;
} xcap_http_resp_t;

/* Self-contained hash primitives (FIPS 180-4 SHA-256 & RFC 1321 MD5) */
void xcap_sha256(const uint8_t *data, size_t len, uint8_t out_digest[32]);
void xcap_md5(const uint8_t *data, size_t len, uint8_t out_digest[16]);
int  xcap_ct_streq(const char *a, const char *b);

/* Header / URI string sanitization & validation */
bool xcap_str_has_ctl_or_crlf(const char *s, size_t len);
bool xcap_validate_target_uri(const char *uri);
bool xcap_validate_etag(const char *etag, bool allow_star, bool *out_weak);

/* simservs XML codec (iterative, XXE-free, zero external XML libraries) */
void xcap_simservs_init(xcap_simservs_t *doc);
int  xcap_simservs_parse(const char *xml, size_t xml_len, xcap_simservs_t *out_doc);
int  xcap_simservs_build(const xcap_simservs_t *doc, char *out_buf, size_t out_cap,
                         size_t *out_len);
bool xcap_simservs_equal(const xcap_simservs_t *a, const xcap_simservs_t *b);

/* RFC 4825 XCAP URI codec */
int xcap_uri_build(const xcap_uri_t *uri, char *out_buf, size_t out_cap, size_t *out_len);
int xcap_uri_build_request_target(const xcap_uri_t *uri, char *out_buf, size_t out_cap,
                                  size_t *out_len);
int xcap_uri_parse(const char *uri_str, size_t uri_len, xcap_uri_t *out_uri);
int xcap_pct_encode_xui(const char *xui, char *out_buf, size_t out_cap, size_t *out_len);
int xcap_pct_decode_xui(const char *enc, size_t enc_len, char *out_buf, size_t out_cap,
                        size_t *out_len);

/* HTTP Digest / GBA-U authentication state machine */
void xcap_auth_init(xcap_auth_ctx_t *ctx, xcap_auth_mode_t mode);
void xcap_auth_clear(xcap_auth_ctx_t *ctx);
int  xcap_auth_parse_challenge(const char *hdr_val, xcap_digest_challenge_t *out_ch);
int  xcap_auth_on_challenge(xcap_auth_ctx_t *ctx, const char *www_auth_val);
int  xcap_auth_build_authorization(xcap_auth_ctx_t *ctx,
                                   const char *method,
                                   const char *request_uri,
                                   const char *username,
                                   const uint8_t *secret,
                                   size_t secret_len,
                                   const char *cnonce,
                                   char *out_hdr_val,
                                   size_t out_cap,
                                   size_t *out_len);
int  xcap_auth_on_response(xcap_auth_ctx_t *ctx, uint16_t status_code,
                           const char *www_auth_val, const char *auth_info_val);

/* ETag optimistic lock & HTTP/1.1 header framing */
void xcap_etag_init(xcap_etag_state_t *st);
int  xcap_etag_on_response(xcap_etag_state_t *st, uint16_t status_code,
                           const char *etag_hdr_val);
int  xcap_http_build_request(const xcap_http_req_t *req, char *out_buf, size_t out_cap,
                             size_t *out_len);
int  xcap_http_parse_response_hdrs(const char *raw, size_t raw_len,
                                   xcap_http_resp_t *out_resp);

/* Human-readable enum helpers */
const char *xcap_cdiv_kind_name(xcap_cdiv_kind_t k);
const char *xcap_media_name(xcap_media_t m);
const char *xcap_behaviour_name(xcap_default_behaviour_t b);
const char *xcap_auth_alg_name(xcap_auth_alg_t alg);
const char *xcap_auth_state_name(xcap_auth_state_t st);
const char *xcap_http_method_name(xcap_http_method_t m);

#ifdef __cplusplus
}
#endif

#endif /* XRING_MODEM_XCAP_PROTO_H */
