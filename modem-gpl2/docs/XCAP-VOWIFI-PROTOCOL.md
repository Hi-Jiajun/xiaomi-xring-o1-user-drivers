**English** | [简体中文](XCAP-VOWIFI-PROTOCOL.zh-CN.md)

# MTK T800 XCAP & VoWiFi Control-Plane Protocol Specification (Station U-4c)

License: **`GPL-2.0-only`** (isolated mere-aggregation boundary inside `modem-gpl2/`).

This document defines the independent wire formats, security invariants, state machine contracts, and provenance boundaries implemented for Station `U-4c` (`xcap_proto.h` / `xcap_core.c`, `vowifi_proto.h` / `vowifi_core.c`, and standalone PIE executable `xring-wfc-xcap-ctl`). Together with Station `U-4a` (`openmipcd`, `openthinmdd`, `openspeechcccid`), this brings the Xiaomi XRING O1 / MediaTek T800 5G host userspace control plane to the 95% to 100% open-source target envelope (excluding on-chip encrypted firmware images and external carrier-gated RCS production authentication).

---

## 0. Provenance Tags & License Isolation Contract

Every technical fact in this document carries an explicit provenance tag:

| Tag | Meaning |
| :--- | :--- |
| `[RFC-STD]` | Public IETF standard (RFC 1321, RFC 2617, RFC 3966, RFC 3986, RFC 4301/4303, RFC 4825, RFC 7230/7232, RFC 7296, RFC 7616) |
| `[3GPP-STD]` | Public 3GPP / ETSI specification (TS 23.003, TS 24.302, TS 24.604, TS 24.607, TS 24.608, TS 24.611, TS 24.615, TS 24.623, TS 33.220, TS 33.222) |
| `[RO-EMPIRICAL]` | Verified offline from read-only OS4.0.5.0 `vendor.img` `libmipc.so` / `libmtkmipc-ril.so` disassembly (see `docs/PROTOCOL.md`) |
| `[INDEPENDENT]` | Independent independent structure, internal state machine, or MIPC TLV key assignment awaiting live modem alignment |
| `[PENDING-L4]` | Wire sub-opcode or TLV key requiring first-packet capture against live T800 baseband / operator Ut/ePDG gateway during L4 testing |

### Mere-Aggregation GPL-2.0-only Boundary

```text
+--------------------------------------------------+
| Apache-2.0 / MIT Telephony Stack (HarmonyOS /    |
| riladapter_host / Settings / Native IMS Adapter) |
+------------------------+-------------------------+
                         | AF_UNIX SOCK_SEQPACKET (SO_PEERCRED)
                         | ZERO static (.a) or dynamic (.so) linkage
+------------------------v-------------------------+
| modem-gpl2/  [SPDX: GPL-2.0-only, standalone]    |
|  - openmipcd          (MIPC /dev/wwanD0MIPC4)    |
|  - openthinmdd        (BROM/FWDL/MD_RFS/SAP_RFS) |
|  - openspeechcccid    (Speech CCCI anti-silence) |
|  - xring-wfc-xcap-ctl (XCAP + IKEv2 + WFC FSM)   |
+--------------------------------------------------+
```

Per `scripts/check_repo_hygiene.py`, `modem-gpl2/` **never** emits `.so` or `.a` library archives (`DT_SONAME=none` on all executables). `xcap_core.c` and `vowifi_core.c` are compiled as self-contained C11 modules linked strictly inside the standalone `xring-wfc-xcap-ctl` PIE executable.

### Explicit RCS Hard Boundary (Honest Out-of-Scope Declaration)

RCS (5G Messaging / GSMA Universal Profile) syntax is publicly specified, **however** production carrier RCS gateways enforce external operator-provisioned mutual TLS client certificates, GBA/UICC bootstrapping attestation, device-model TAC whitelists, and server-side registration approval outside device control. Consequently, **RCS production gateway authentication is explicitly NOT covered by open-source replacement in this repository**.

---

## 1. XCAP Supplementary Services (`3GPP TS 24.623` / `RFC 4825`)

### 1.1 Supported `simservs` Services (`[3GPP-STD]`)

Root element: `<simservs xmlns="http://uri.etsi.org/ngn/params/xml/simservs/xcap" xmlns:cp="urn:ietf:params:xml:ns:common-policy">`.
The parser strips arbitrary XML namespace prefixes (e.g., `ss:`, `cp:`) to match 3GPP local names while verifying exact start/end tag name pairing (including prefix).

| Service | 3GPP Spec | XML Element Local Name | Key Fields / Conditions |
| :--- | :--- | :--- | :--- |
| **CDIV** | TS 24.604 | `communication-diversion` | `active` (`true`/`false`), optional `NoReplyTimer` (`5..180` s), rules inside `ruleset`/`rule`: **CFU** (no condition), **CFB** (`busy`), **CFNRy** (`no-answer`), **CFNRc** (`not-reachable`), optional `rule-deactivated`, `media` (`all`/`audio`/`video`), `forward-to`/`target` (`sip:`/`sips:`/`tel:` URI), notification flags |
| **CW** | TS 24.615 | `communication-waiting` | `active` (`true`/`false`) |
| **OIP** | TS 24.607 | `originating-identity-presentation` | `active` (`true`/`false`) |
| **OIR** | TS 24.607 | `originating-identity-presentation-restriction` | `active`, optional `default-behaviour` (`presentation-restricted` / `presentation-not-restricted`) |
| **TIP** | TS 24.608 | `terminating-identity-presentation` | `active` (`true`/`false`) |
| **TIR** | TS 24.608 | `terminating-identity-presentation-restriction` | `active`, optional `default-behaviour` (`presentation-restricted` / `presentation-not-restricted`) |
| **ICB** | TS 24.611 | `incoming-communication-barring` | `active`, up to `16` `ruleset`/`rule` entries (`allow`, `rule-deactivated`, `anonymous`, `roaming`, `international`, `international-exHC`, `identity`/`one@id`) |
| **OCB** | TS 24.611 | `outgoing-communication-barring` | `active`, up to `16` `ruleset`/`rule` entries (same condition matrix) |

### 1.2 Hardened Iterative XML Parser Limits (`[INDEPENDENT]`)

To eliminate XXE, Billion Laughs, stack overflow, and injection vulnerabilities without any third-party XML dependency:

- **Zero C recursion**: Iterative explicit tag stack capped at `XCAP_MAX_DEPTH = 16`.
- **Document size ceiling**: `XCAP_MAX_XML_BYTES = 65536` (64 KiB).
- **Node count ceiling**: `XCAP_MAX_NODES = 256` total opening/self-closing elements; `XCAP_MAX_ATTRS_PER_TAG = 16`.
- **XXE / DTD total ban**: `<!DOCTYPE`, `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST`, `<!NOTATION`, `<![INCLUDE`, `<![IGNORE`, and `<![CDATA[` are rejected Fail-Closed (`-EPERM` for DTD/ENTITY declarations). Only well-formed `<!-- ... -->` comments (without inner `--`) are skipped.
- **Entity whitelist (single-pass, zero re-expansion)**: Only `&lt;`, `&gt;`, `&amp;`, `&quot;`, `&apos;`, and strictly bounded numeric character references (`&#DD;`, `&#xHH;`) resolving to valid non-control XML 1.0 Unicode scalar values (rejects `0x00`, `< 0x20` except `\t`/`\n`/`\r`, `0x7F`, UTF-16 surrogates `0xD800..0xDFFF`, `> 0x10FFFF`). Arbitrary `&custom;` entities return `-EPERM`.
- **Control characters & duplicate structures**: Embedded NUL bytes, non-XML control characters, duplicate attribute names on one element, duplicate top-level service blocks (e.g., two `communication-diversion`), duplicate child structures (`ruleset`, `rule@id` across CDIV/ICB/OCB, `conditions`, `actions`, `media`, `identity`, `one`, `forward-to`, notification flags, repeated condition markers), `<forward-to>` lacking `<target>`, nested child elements inside simple text/empty elements, non-whitespace stray text inside known `simservs` containers, non-`true`/`false` booleans, arbitrary processing instructions (only one leading `<?xml ... ?>` permitted), multiple root elements, and trailing non-whitespace outside `<simservs>` are rejected.
- **Target URI validation**: Forwarding targets and barring identities require `sip:`, `sips:`, or `tel:` scheme (RFC 3966 requires at least one phone digit before `;` and restricts letters/`=` to parameters; RFC 3261 enforces strict `host[:port]` validation including RFC 4291 IPv6 literals) and reject CR, LF, NUL, encoded control bytes, whitespace, `<`, `>`, and quotes.

### 1.3 RFC 4825 XCAP URI Grammar & Traversal Guards (`[RFC-STD]`)

```text
<scheme>://<host>[:<port>][/<root_prefix>]/<auid>/(users/<pct-XUI>|global)/<document>[~~/<node_selector>][?<ns_bindings>]
```

- `scheme`: strictly `http` or `https`.
- `host`: DNS hostname, IPv4, or bracketed IPv6 (`[...]`); rejects whitespace, CRLF, `@`, `/`, `\`, `?`, `#`, control bytes.
- `root_prefix` / `auid` / `document`: reject empty segments (`//`), `\`, `.`, `..`, percent-encoded traversal (`%2e`, `%2f`, `%5c`, `%00`), and double-encoded traversal (`%25`).
- `XUI`: decoded logical identity (e.g., `sip:alice@ims.example.invalid`, `tel:+15550100`); percent-encoded per RFC 3986 on build and strictly decoded on parse (rejects truncated/non-hex `%XX`, `%00`, `%0A`, `%0D`, `%2F`, `%5C`, control chars, `.`, `..`).
- `node_selector`: optional path after `~~/`; rejects `..`, `\`, `//`, `%00`, `%2e`, `%2f`, `%5c`, CRLF, control bytes.

### 1.4 HTTP/1.1 Digest / GBA-U Auth State Machine & ETag Optimistic Lock (`[RFC-STD]`, `[3GPP-STD]`)

- Algorithms supported: `SHA-256`, `SHA-256-sess` (RFC 7616), `MD5`, `MD5-sess`, and `AKAv1-MD5` (RFC 2617 / 3GPP TS 33.102 legacy Ut). Uses pure C11 self-contained FIPS 180-4 SHA-256 and RFC 1321 MD5 (`uint32_t` round tables; zero hardcoded key material).
- **GBA-U (`3GPP TS 33.220` / `TS 33.222`)**: Appends `3gpp-gba-uicc` product token to `User-Agent`; `username` carries the `B-TID` and secret carries the caller-supplied ephemeral `Ks_int_NAF` (never stored statically; wiped immediately with `modem_secure_zero()`).
- **Auth states**: `INIT -> CHALLENGED -> AUTHENTICATED` (with bounded `STALE_RETRY` when `stale=true`, capped at `max_stale_retries = 2` to prevent infinite 401 loops, and `FAILED` on exhaustion or `nc == UINT32_MAX` saturation to forbid nonce-count wraparound).
- **`Authentication-Info` verification**: Strict RFC 7616 Sec. 3.5 key whitelist (`nextnonce`, `qop`, `rspauth`, `cnonce`, `nc`), `qop=auth` / `nc` / `cnonce` echo verification, constant-time `rspauth` comparison, `MD5-sess`/`SHA-256-sess` `cnonce-prime` caching across `nc >= 2` (emitting `cnonce` even when `qop` is absent), `nextnonce` rotation (resetting `nc = 0` and clearing cached session state), and `modem_secure_zero()` wipe on every failure path.
- **ETag optimistic concurrency (RFC 7232)**: Strict validation of `"opaque-tag"`, `W/"opaque-tag"`, or `*` for `If-Match` / `If-None-Match`; `HTTP 412 Precondition Failed` marks `conflict = true` so callers re-fetch before retry.
- **Anti-smuggling & anti-CRLF**: Every header input rejects `\r`, `\n`, `\0`, `< 0x20`, `0x7F` (`-EPERM`). Response parser enforces RFC 7230 `tchar` header names, rejects empty auth/TE/CT headers, dual `Content-Length` + `Transfer-Encoding`, and conflicting duplicate `Content-Length`, `ETag`, or `Authentication-Info` values.

---

## 2. RFC 7296 IKEv2 Wire Format & XFRM Control Descriptor (`[RFC-STD]`)

### 2.1 28-Byte Fixed IKEv2 Header (Big-Endian / Network Byte Order)

Locked via `_Static_assert(sizeof(ikev2_hdr_t) == 28)`.

| Offset | Size | Field | Validation Rules |
| :---: | :---: | :--- | :--- |
| `+0x00` | 8 | `init_spi` | Big-endian `u64`; **MUST NOT be `0`** (RFC 7296 Sec. 3.1) |
| `+0x08` | 8 | `resp_spi` | `0` on `IKE_SA_INIT` request; non-zero on `IKE_AUTH`/`CREATE_CHILD_SA`/`INFORMATIONAL` and normal `IKE_SA_INIT` response (`0` permitted only on single-Notify error `IKE_SA_INIT` response per RFC 7296 Sec. 2.6, e.g. `COOKIE`/`INVALID_KE_PAYLOAD`) |
| `+0x10` | 1 | `next_payload` | First payload type (`0 = NONE` only when `length == 28`) |
| `+0x11` | 1 | `version` | Major=`(v >> 4)`, Minor=`(v & 0x0F)`; requires `major == 2` (`major > 2` returns `-EPROTONOSUPPORT`) |
| `+0x12` | 1 | `exchange_type` | `34=IKE_SA_INIT`, `35=IKE_AUTH`, `36=CREATE_CHILD_SA`, `37=INFORMATIONAL` |
| `+0x13` | 1 | `flags` | Bit 3 `0x08=INITIATOR`, Bit 4 `0x10=VERSION`, Bit 5 `0x20=RESPONSE`; reserved bits `0xC7` MUST be `0` |
| `+0x14` | 4 | `msg_id` | Big-endian `u32`; MUST be `0` for `IKE_SA_INIT` (RFC 7296 Sec. 2.2) |
| `+0x18` | 4 | `length` | Big-endian `u32`; strictly `28 <= length <= 65536` and `length == wire_len` |

### 2.2 4-Byte Generic Payload Header (Big-Endian)

Locked via `_Static_assert(sizeof(ikev2_payload_hdr_t) == 4)`.

| Offset | Size | Field | Validation Rules |
| :---: | :---: | :--- | :--- |
| `+0x00` | 1 | `next_payload` | Next payload type; for `SK (46)` / `SKF (53)`, identifies first *decrypted* inner payload and terminates cleartext walk |
| `+0x01` | 1 | `flags` | Bit 7 `0x80 = CRITICAL`; unknown payload type with `CRITICAL=1` returns **`-ENOTSUP`** and populates `unsupported_critical_type` (RFC 7296 Sec. 2.5); `CRITICAL=0` unknown payload is skipped |
| `+0x02` | 2 | `length` | Big-endian `u16`; strictly `>= 4` and `<= remaining_bytes` (prevents underflow/wrap/overread) |

Additional structural checks:
- `SK (46)` / `SKF (53)` MUST be the final payload on the wire (`off + plen == total_len`) and are forbidden inside cleartext `IKE_SA_INIT`. For `SKF (53)` (RFC 7383 Sec. 2.5), `body_len >= 4`, `1 <= frag_num <= total_frags`, and `next_payload == 0` when `frag_num > 1`.
- `Notify (41)` requires `body_len >= 4` and `4 + spi_size <= body_len`.
- `Delete (42)` requires `body_len >= 4` and `4 + (uint64_t)spi_size * num_spis == body_len` (64-bit overflow-safe).
- `NAT-T (UDP/4500)` prepends the 4-byte Non-ESP Marker `0x00000000` (RFC 3948 / RFC 7296 Sec. 2.23). All wrap/unwrap/build routines reject overlapping source and destination buffers.

### 2.3 XFRM / IPsec Control-Plane Descriptor (`[INDEPENDENT]`)

`wfc_xfrm_sa_desc_t` carries only negotiated tunnel parameters (IPv4/IPv6 outer endpoints, inner UE tunnel IP + prefix length, non-zero `spi_in`/`spi_out`, `reqid`, cipher/integrity/DH identifiers, NAT-T ports, soft < hard lifetimes, MTU `1280..1500`, interface name, and `key_len_bits`). **Zero key material is embedded or hardcoded.** AEAD algorithms (`AES-GCM-16`, `CHACHA20-POLY1305`) must pair with `WFC_INTEG_NONE_AEAD`; non-AEAD (`AES-CBC`) must pair with a non-NONE integrity algorithm.

### 2.4 3GPP ePDG FQDN Construction (`[3GPP-STD]`, TS 23.003 Sec. 19.4.2.3)

- Standard: `epdg.epc.mnc<3-digit>.mcc<3-digit>.pub.3gppnetwork.org`
- Emergency (SOS): `sos.epdg.epc.mnc<3-digit>.mcc<3-digit>.pub.3gppnetwork.org`
- 2-digit MNC values are zero-padded on the left (e.g. `01` -> `mnc001`). Strictly rejects non-digit or wrong-length MCC/MNC.

---

## 3. VoWiFi (`WFC_*`) State Machine (`[INDEPENDENT]` / `[3GPP-STD]`)

10-state thread-safe (`pthread_mutex_t`) control-plane machine:

```text
IDLE -> DNS_EPDG -> IKE_SA_INIT -> IKE_AUTH -> HO_WIFI_ATTACH -> REGISTERED
                                                                  |  ^  |  ^
                 HO_LTE_TO_WIFI <---------------------------------+  |  |  |
                 HO_WIFI_TO_LTE <------------------------------------+  |  |
                 DPD_RECOVERY   <---------------------------------------+--+
                 TEARDOWN       -> IDLE
```

Key operational invariants:
1. **Wi-Fi RSSI hysteresis (anti-ping-pong)**: `wifi_rssi_enter_dbm > wifi_rssi_exit_dbm` with minimum `>= 3 dB` gap (default `-65 dBm` enter / `-75 dBm` exit). Signals inside the deadband (`-74..-66 dBm`) preserve the current access without triggering oscillation (`ho_suppressed_hysteresis++`).
2. **Handover dwell timer**: Minimum `ho_dwell_ms` (default `5000 ms`) between completed handovers suppresses rapid back-and-forth transitions (`ho_suppressed_dwell++`).
3. **Airplane mode VoWiFi**: When `airplane_mode == true` and `airplane_mode_allow_wfc == true` and Wi-Fi is connected above enter threshold, registration proceeds normally while cellular IMS handovers (`HO_WIFI_TO_LTE`) are suppressed.
4. **Emergency call ePDG fallback**:
   - Emergency active + no usable cellular coverage + Wi-Fi connected (`rssi > exit_dbm`) -> builds `sos.epdg.epc...` FQDN and initiates SOS ePDG registration even if normal WFC preference is `CELLULAR_PREFERRED` or disabled (`emergency_allow_fallback=true`); when `WFC_EV_EMERGENCY_END` fires on an active `sos.epdg.epc...` session, the emergency tunnel is torn down cleanly rather than repurposed for normal IMS (TS 24.302).
   - Emergency active + Wi-Fi lost / DPD exhausted + cellular available -> emits `WFC_ACT_EMERGENCY_CELL_FALLBACK`.
5. **NAT-T keepalive & DPD exponential backoff**:
   - Periodic NAT-T keepalive (`natt_keepalive_ms`, default `20000 ms`) when `natt_detected == true` in `REGISTERED`.
   - DPD trigger after `dpd_interval_ms` idle -> `DPD_RECOVERY`, retrying with `min(dpd_max_backoff_ms, dpd_base_backoff_ms * 2^retry)` computed with overflow-safe bounded shift. `WFC_EV_DPD_RSP` returns to `REGISTERED`; exhausting `dpd_max_retries` triggers `HO_WIFI_TO_LTE` (if cell available and not airplane mode) or `TEARDOWN`.
6. **Zero busy-wait deadline**: `wfc_fsm_next_deadline_ms()` exports the exact earliest timer deadline using saturating `uint64_t` arithmetic so callers can block in `poll()`.

---

## 4. T800 MIPC `WFC_*` Wire Bridge (`[RO-EMPIRICAL]` + `[PENDING-L4]`)

Encapsulated inside the verified **16-byte MIPC header** (`magic=0x24541984`, LE) + **8-byte aligned TLV** stream (`mipc_codec.c`, see `docs/PROTOCOL.md` Sec. 1):

- `[RO-EMPIRICAL]`: Outer 16B header, `txid=0xFFFF` for `IND` (`0x4000..0x7FFF`), `payload_len < 0xFFF0`, 8B TLV alignment, and reserved `0x0B00..0x0B09` WFC request block are confirmed in `docs/PROTOCOL.md`. Because OS4.0.5.0 `libmtkmipc-ril.so` did not directly emit `0x0B00..0x0B09` (dispatched via operator helper / `ImsService.apk`), the sub-opcode and TLV key table below is `[INDEPENDENT / PENDING-L4]`:

| `msg_id` | Name | Class | Primary TLVs (8B-aligned) |
| :---: | :--- | :---: | :--- |
| `0x0B00` | `WFC_SET_CONFIG_REQ` | REQ | `wfc_enabled (u8)`, `mode (u8)`, `rssi_enter (u16/i16)`, `rssi_exit (u16/i16)` |
| `0x0B01` | `WFC_GET_CONFIG_REQ` | REQ | none / query mask |
| `0x0B02` | `WFC_REG_NOTIFY_REQ` | REQ | `state (u8)`, `registered (u8)`, `rat (u8)`, `natt (u8)`, `init_spi (u64/8B)`, `resp_spi (u64/8B)`, `epdg_fqdn (cstr)` |
| `0x0B03` | `WFC_HANDOVER_REQ` | REQ | `direction (u8: 1=L2W, 2=W2L)`, `pdn_id (u8)`, `cause (u16)`, `rssi_dbm (i16)`, `rsrp_dbm (i16)` |
| `0x0B04` | `WFC_PDN_ACT_REQ` | REQ | `pdn_id (u8)`, `active=1 (u8)`, `af (u8)`, `prefix_len (u8)`, `emergency (u8)`, `mtu (u16)`, `inner_ip (4B/16B)`, `[apn (cstr)]` |
| `0x0B05` | `WFC_PDN_DEACT_REQ` | REQ | `pdn_id (u8)`, `active=0 (u8)`, `af (u8)`, `prefix_len (u8)`, `emergency (u8)`, `mtu (u16)`, `[apn (cstr)]` |
| `0x0B06` | `WFC_WIFI_STATUS_REQ` | REQ | `connected (u8)`, `rssi_dbm (i16)`, `airplane (u8)` |
| `0x0B07` | `WFC_KEEPALIVE_REQ` | REQ | `seq (u32)`, `state (u8)`, `natt (u8)`, `interval_ms (u32)` |
| `0x0B08` | `WFC_EMERGENCY_REQ` | REQ | `active (u8)`, `fallback_cell (u8)`, `fqdn (cstr)` |
| `0x0B09` | `WFC_DPD_STATUS_REQ` | REQ | `in_recovery (u8)`, `retry (u8)`, `backoff_ms (u32)` |
| `0x4B00` | `WFC_REG_STATE_IND` | IND (`0xFFFF`) | Same layout as `0x0B02` |
| `0x4B01` | `WFC_HANDOVER_IND` | IND (`0xFFFF`) | Same layout as `0x0B03` |
| `0x4B02` | `WFC_PDN_STATE_IND` | IND (`0xFFFF`) | Same layout as `0x0B04` |
| `0x4B03` | `WFC_HEARTBEAT_IND` | IND (`0xFFFF`) | Same layout as `0x0B07` |
