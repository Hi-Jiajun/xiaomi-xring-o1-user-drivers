**English** | [简体中文](PROTOCOL.zh-CN.md)

# MTK T800 Host Control-Plane Wire Protocol Specification (OS4.0.5.0 Verified)

This document records the independent wire specifications implemented in `modem-gpl2/` and every constant verified directly from OS4.0.5.0 `vendor.img` disassembly and the open-source `mtk_pcie_wwan` kernel driver (`mtk_port.c`, `mtk_port.h`, `mtk_port_io.c`, `mtk_pwrctl.h`).

## 0. Verified Reference Binary Hashes (Known-Good OS4.0.5.0 `vendor.img`)

Recorded solely as offline rollback provenance anchors (zero binaries are shipped here):

| Image Path | Size (B) | SHA-256 |
| :--- | ---: | :--- |
| `/lib64/libmipc.so` | 133,528 | `f8cb75f7de50451479a072f327c421dd459f8d4ca6da663b777953b1feeb68c0` |
| `/lib64/libmtkmipc-ril.so` | 3,906,128 | `3115672949f951cf0c7a55eafe6ffc821f7661315082e659ba4978d1ac8d96dc` |
| `/lib64/libmtk-ril.so` | 4,801,584 | `9950ae1cce389cf580d039213761002b589e308a4e2e367e7ca40e9834f5ecf4` |
| `/bin/hw/mtkfusionrild` | 51,456 | `396b4341079681d9ce3005cad8dacd14988d04edae5025d0988023b86e20579d` |
| `/bin/mtk_thinmd` | 203,424 | `f19fcd0a7385c12e235d37a7cc391a2fb96321806bd93068685b31c1d503880e` |
| `/bin/md_rfs` | 134,984 | `e6a078f8f2e9f9af968912e17ef2b8d488632a68bb6a46624b32982babcb4081` |
| `/bin/mtk_remotefsd` | 68,040 | `02d983dcc746b33acaec2d190e792849ca02bbd7103baa561adf4e631f237adc` |
| `/lib64/libaudioserviceimpl.so` | 3,113,464 | `eec232a6a96a6b38cca3834e740047be33adc05fc9019087826da5aaeb4a261b` |

Total proprietary RIL pair (`libmtk-ril.so` + `libmtkmipc-ril.so`): `8,707,712 B` (~8.71 MB).

---

## 1. OpenMIPC (`libmipc.so`, `/dev/wwanD0MIPC4`)

### 1.1 16-Byte Header (`mipc_wire_hdr_t`, Little-Endian)

Verified at `mipc_msg_init` (`0x11bd8..0x11c84`) and `mipc_msg_serialize` (`0x125f0..0x126e4`):

| Offset | Type | Field | Verified Value / Behavior |
| :---: | :---: | :--- | :--- |
| `+0x00` | `u32` | `magic` | `0x24541984` (`mov w8, #0x1984; movk w8, #0x2454, lsl #16` @ `0x11c20`) |
| `+0x04` | `u32` | `reserved0` | `0` (`stp xzr, xzr, [x19]` @ `0x11c2c`) |
| `+0x08` | `u8` | `sim_ps_id` | SIM/PS slot index (`0`, `1`, ...) (`0x11c34`) |
| `+0x09` | `u8` | `hdr_flags` | `0` |
| `+0x0A` | `u16` | `msg_id` | Top 2 bits `(msg_id >> 14)`: `0=REQ/CNF`, `1=IND`, `2=CMD/RSP`, `3=NTF` (`0x11c14`) |
| `+0x0C` | `u16` | `txid` | `0xFFFF` for `IND` (`0x4000..0x7FFF`) and `NTF` (`0xC000..0xFFFF`) (`0x11c7c`); monotonic counter for `REQ`/`CMD` (independent skips `0` and `0xFFFF`) |
| `+0x0E` | `u16` | `payload_len` | Strictly `< 0xFFF0` (`lsr w8, w2, #4; cmp w8, #0xfff; b.lo` @ `0x12618`), 8-byte aligned |

### 1.2 8-Byte Aligned TLV (`mipc_tlv_hdr_t`) & **Machine-Code Erratum #1**

- Prefix: `{ u16 type; u16 len; }` (`4` bytes). `type & 0x8000` is the array flag; lookup key is `type & 0x7FFF` (`0x11f38`, `0x1232c`).
- For **`len > 0`**: `wire_size = (4 + len + 7) & ~7 = (len + 0x0B) & ~7` (`0x11f60..0x11f68`). Trailing padding bytes are zero-filled.
- **ERRATUM #1 (`len == 0` array descriptor TLV)**: Prior summary docs listed `((4 + len + 7) & ~7)` uniformly, which gives `8` bytes for `len == 0`. Direct disassembly of `mipc_msg_add_tlv` (`0x11f24..0x11f30`), `mipc_msg_serialize_cb` (`0x125b4..0x125c0`), and `mipc_msg_deserialize` (`0x127ac..0x127cc`) proves that **`len == 0` encodes a 12-byte (`0x0C`) array-index descriptor body (`16` bytes / `0x10` total on wire)**.
- **OEM Security Bug Fixed in Independent**: At `libmipc.so:0x127b4`, `mipc_msg_deserialize` reads `ldrh w8, [x23, #0xc]` when `len == 0` *before* checking `end - (x23 + 4) >= 12` (at `0x127dc`), enabling a 10-byte out-of-bounds read on truncated frames. `mipc_decode_frame()` verifies `rem >= padded_len` (16 bytes for `len == 0`) *before* accessing any body bytes.

### 1.3 Verified `msg_id` Constants (`libmtkmipc-ril.so` `obtainMipcData` audit)

Directly confirmed across 264 unique `msg_id` call sites in `libmtkmipc-ril.so`:
`0x0003` (`SYS_AT_REQ`, x6), `0x0059` (`SYS_MULTI_SIM_CONFIG_REQ`, x1), `0x0101` (`APN_SET_IA_REQ`, x1), `0x0201` (x1), `0x0203` (x1), `0x0205` (x4), `0x0403` (x7), `0x0407` (x4), `0x0411` (x1), `0x0427` (x1), `0x0489` (x1), `0x0605` (`SMS_SEND_REQ`, x2), `0x0901` (`CALL_DIAL_REQ`, x2), `0x0905` (`CALL_HANGUP_REQ`, x2), `0x0A00` (x4), `0x0A02` (x3), plus unsolicited `0x4901` (`CALL_STATUS_IND`) and `0x4A05` (`IMS_REG_STATE_IND`). Note: `0x0B00..0x0B09` WFC messages did not appear in `libmtkmipc-ril.so` (routed via operator library / `ImsService.apk`).

---

## 2. OpenThinMD + OpenRFS (`mtk_thinmd`, `md_rfs`, `mtk_remotefsd`)

### 2.1 ThinMD Firmware Staging & Power Control

- `/dev/wwan_pwrctl` ioctl magic `'G'` (`mtk_pwrctl.h:10-21`): `POWER_ON (0x40044700)`, `POWER_OFF (0x40044701)`, `WARM_RESET (0x40044702)`, `COLD_RESET (0x40044703)`, `TRIGGER_EXCEPTION (0x40044705)`, `POWERUP (0x4004470A)` (confirmed in `mtk_thinmd @ 0x107ec`).
- Verified firmware manifest (`mtk_thinmd` rodata strings):
  1. Stage 1 BROM (`/dev/wwanD0BromDownload`, `PORT_F_RAW_DATA`, success status `0x1000` @ `0x181f0`): `/mnt/vendor/firmware/sap/preloader.bin`
  2. Stage 2 FWDownload (`/dev/wwanD0FWDownload`, `PORT_F_RAW_DATA`):
     - `/mnt/vendor/firmware/sap/efuse.img` (optional)
     - `/mnt/vendor/firmware/sap/boot-bundle.img`
     - `/mnt/vendor/firmware/sap/sys-bundle.img`
     - `/mnt/vendor/firmware/md/modem-bundle.img`
     - `/data/vendor/md_rfs/nv_preload.fw` (optional; magic **`0xA5A5B4B4`** verified at `md_rfs @ 0x19c5c..0x19c6c`)

### 2.2 MD_RFS (`/dev/wwanD0MDRFS`) — **Machine-Code Erratum #2**

Because `mtk_port.c:76-77` sets `PORT_F_RAW_DATA | PORT_F_FORCE_HOLD_DATA | PORT_F_FORCE_NO_SPILT_PACKET` on `MDRFS`, the kernel does **not** strip or prepend the 16-byte CCCI header on this port. Userspace directly frames a **20-byte header (`0x14`)** (`md_rfs @ 0x11c40..0x11cb0`):
- `+0x00 u32 data0`: bit 31 (`0x80000000`) = continuation flag when remaining body exceeds `0x0D80` (`3456` B);
- `+0x04 u32 packet_len`: `20 + chunk_len`;
- `+0x08 u32 channel_seq`: `0x80000000 | ((seq & 0x7FFF) << 16) | ch_id` (`CCCI_MD_RFS_RX=0x200E`, `TX=0x200F`, 15-bit sequence wraps `0x7FFF -> 0` @ `0x11c9c`);
- `+0x0C u32 reserved`;
- `+0x10 u32 op_id`.

10 drive table paths verified at `md_rfs` file offset `0x20018..0x20180` (stride `0x24`) and drive prefix dispatch `Z:, X:, Y:, W:, V:, U:, T:, S:, R:, Q:` verified at `md_rfs @ 0xc2e8..0xc448`: `nvdata/md`, `protect_f/md`, `protect_s/md`, `/vendor/firmware` (RO), `nvdata/md_cmn`, `mdlpm`, `/vendor/etc/mdota` (RO), `nvcfg`, `/vendor/etc/md` (RO), `data/vendor/etc/md`. Independent `rfs_context_t` isolates `MD_RFS` and `SAP_RFS` open handles by domain (`RFS_DOMAIN_MD` vs `RFS_DOMAIN_SAP`), enforces 15-bit sequence continuity across fragmented chunks, and resets partial reassembly plus closes domain handles on link drop.

### 2.3 SAP_RFS (`mtk_remotefsd`, `/dev/wwanD0SAPRFS`)

Unlike `MDRFS`, `SAPRFS` uses `PORT_F_ALLOW_DROP` (kernel handles CCCI header). Userspace frames verified at `mtk_remotefsd @ 0x419c..0x460c`:
- 12-byte header: `{ u32 magic = 0x12345678; u32 item_count; u32 opcode; }`
- 8-byte TLV items: `{ u16 id; u16 type; u32 len; u8 val[len]; }` (`type == 0x0010` encodes a nested message, bounded in independent to depth `<= 4`).
- 7 virtual mounts: `/aee`, `/netlog`, `/gnss`, `/gnss_log`, `/lbs`, `/sap_config`, `/connsyslog_fw`.
- Note: OEM `mtk_remotefsd` imports `chmod`/`fchmod`; independent `openthinmdd` removes both syscalls completely (`fchmod=0, chmod=0`) and returns `-EPERM` for `OP_CHMOD`.

---

## 3. OpenSpeechCCCI (`libaudioserviceimpl.so`)

Verified against `SpeechMessengerNormal` and `SpeechDriverNormal` symbols:
- Channels:
  - `/dev/wwanD0AUD` (`openCcciDriver @ 0x26ec58`, MD speech CCCI `TX=0x2005 / RX=0x2004`)
  - `/dev/wwanD0Speech` (`openCldma0Driver @ 0x26eddc`, sAP speech `TX=0x1029 / RX=0x1028`, `0xBABA` raw sync frames @ `0x26f7d4`)
  - `/dev/wwanD0MIPC6` (`mipc_worker_thread @ 0x168200`, MIPC `SYS_AT_REQ 0x0003` audio sideband)
- `sph_ccci_buf_t` size = **`0x0D84` (`3460` B)** (`0x26e840`): `0x0D80` (`3456` B) wire payload + `+0xD80 u8 buffer_type` + `+0xD82 u16 wire_len`.
- **Mailbox (`buffer_type=0`, 16 B, `0x26f184`)**: `{ u32 0xFFFFFFFF; u16 param16; u16 msg_id; u32 channel=0x2005; u32 param32; }`.
- **Payload TX (`buffer_type=1`, `22 + len` B, `len <= 0x0D6A = 3434`, `0x26f20c..0x26f394`)**: `16B CCCI (data0=0, data1=len+6, ch=0x2005, rsv_lo=len+6, rsv_hi=msg_id)` + `u16 sync=0xA2A2` + `u16 data_type` + `u16 len` + `u8 payload[len]`.
- **Payload RX (`buffer_type=2`, `26 + len` B, `len <= 0x0D66 = 3430`, `0x26f4d0..0x26f508`)**: same header + `u16 idx @ +0x16` + `u16 total @ +0x18` + `u8 payload[len] @ +0x1A`.
- **sAP Sync (`buffer_type=3`, 4 B, `0x26f7d4..0x26f7f0` & `0x26f550`)**: `0xBA, 0xBA, u16 msg_id`.
- **ACK Pairing & `getSyncType` Tables (`isAckMessageInPair @ 0x270c70`, `getSyncType @ 0x27083c`)**: AP->MD `0x2Fxx` pairs with MD->AP `0xAFxx` iff `(req_msg_id | 0x8000) == ack_msg_id`. Complete 31/31 AP need-ACK (`sync_type=0x01` @ `0xAA704`, incl. `0x2F49/0x2F79/0x2F7B/0x2F80/0x2FB0/0x2FB1/0x2FB4/0x2FB6/0x2FB7`) and 32/32 MD ACK-back (`sync_type=0x81` @ `0xAA7C6`, incl. `0xAF81`) sets implemented.
- **Anti-Silence Call Open Sequence**: On `CALL_OPEN`, `openspeechcccid` executes `0x2F20 (SPH_ON) -> 0xAF20 -> 0x2F08(0) (UL unmute) -> 0xAF08 -> 0x2F0A(0) (DL unmute) -> 0xAF0A -> ACTIVE_UNMUTED` before asserting `ul_muted=0, dl_muted=0, fk_incall=1`. DL-only mute suppresses DL broadcast without blocking UL frames.
- **Verified Call On/Off Opcodes (`SpeechDriverNormal`)**: `SpeechOnByApplication` (`0x26e378..0x26e4d0`) emits `0x2FC0` (128B payload `dtype=0x19`) + `0x2F20` (`MSG_A2M_SPH_ON`, rollback `0x2FC1`); `SpeechOffByApplication` (`0x26e608..0x26e6d8`) emits `0x2FC1` + `0x2F21` (`MSG_A2M_SPH_OFF`). Matches the `getSyncType` table bound `0x2F00 + 0xC1 = 0x2FC1` (`0x270848`).
- **Control Messages (`processModemControlMessage @ 0x26d534`)**:
  - `0xAF75` (`NETWORK_CODEC_INFO`): signed `int16_t sp = param16`; if `sp < 0` then `band = (param16 >> 4) & 3` else `band = (param16 >> 3) & 7`; `codec = param16 & 0xF` (`0x26d660..0x26d694`).
  - `0xAF90` (`MD_ALIVE`): replied with `0x2F90`.
  - `0xAFA0` (`MD_RESET`): clears speech-on state to prevent silent call deadlock and replies with `0x2FA0`.

---

## 4. OpenMIPC HRil Adapter & Bridge (`openmipc_hril_adapter.c`, `openmipc-hril-bridge`)

To comply strictly with the `GPL-2.0-only` mere-aggregation boundary enforced by `scripts/check_repo_hygiene.py`, the HarmonyOS HRil protocol adapter (`openmipc_hril_adapter.h` / `openmipc_hril_adapter.c`) is compiled exclusively inside the standalone PIE executable `openmipc-hril-bridge` (zero `.so`/`.a` linkage into Apache-2.0 `riladapter_host`).

- **Northbound Wire Framing (`24B DJSC`, `SOCK_SEQPACKET` + `SO_PEERCRED`)**:
  - `magic = 0x444A5343 ("DJSC")`, `version = 1`, `subsys = 5 (RIL)`, `fd_count = 0`, matching the HarmonyOS `ril.v1` request/response/event opcode set (`0x0001..0x0605`, unsolicited `0x8100..0x8600`, plus `0x0580` XCAP/VoWiFi status).
  - Unsolicited event payloads match the exact HarmonyOS RIL vendor wire contract: `EVT_NET_REG (0x8300)` carries CS (`ril_request=1`) / PS (`ril_request=2`) domain-tagged `56B` `reg_status` structs; `EVT_DATA_CALL (0x8400)` carries the full `2168B` `pdp_list` snapshot; `EVT_CALL_STATE (0x8500)` carries `{in_call, voice_domain}`; `EVT_IMS_CALL_STATE (0x8502)` carries the full `1304B` `call_list` snapshot.
- **Compile-Time Locked 64-Bit HarmonyOS Binary ABI Projections**:
  - `HRilCardState` (`24B`, HarmonyOS `simState`: `0=NOT_INSERTED, 1=READY, 2=PIN, 3=PUK, 6=NETWORK_LOCK`; rejects Android `5`; clears cached raw PII and emits empty wire `iccid` when removed);
  - `HRilRssi` (`64B`, exact LTE order `rxlev@0x20, rsrq@0x24, rsrp@0x28, snr@0x2c` with 3GPP LTE RSSNR `[-200, 300]` and 5G NR `rsrp@0x34, rsrq@0x38, sinr@0x3c` `[-230, 500]`);
  - `HRilRegStatusInfo` (`40B`, independent CS `regType=1` `CsRadioTech` and PS `regType=2` `PsRadioTech` with `LTE=9, IWLAN=11, NR=12` and NR SA/EN-DC flags; WFC deregistration restores last cellular RAT);
  - `HRilDataCallResponse` (`96B`, IPv4/IPv6/IPV4V6, DNS, Gateway, MTU `1280..9000`, P-CSCF, PDU Session ID; multi-PDP authoritative list sync);
  - `HRilSmsResponse` (`24B`, strict even-length hex PDU validation `<= 558` hex chars);
  - `HRilCallInfo` (`72B`) and **`HRilImsCallInfo` (`120B / 0x78`)** with all 29 field offsets locked via `_Static_assert` (`callDomain@0x38 = 2 PS`, `imsDomain@0x44 = 1 VoLTE/VoNR`, non-empty `"unknown"` fallback when number is empty; multi-call authoritative list sync and `OP_IMS_ANSWER`/`OP_IMS_REJECT` incoming-call index resolution);
  - `HRilImsSrvStatusList` (`232B`, 4 services: Voice/VT/SMS/UT, integrating `xcap_core` and `vowifi_core` `IWLAN` routing) and `HRilOps` (`64B`).
- **Fail-Closed Runtime Isolation Gate**:
  - Disabled by default unless `--enable-flag` points to a regular non-symlink file containing exact `"1"` (or explicit `--force-enable` for isolated testing). Hot-disabling the flag file immediately disconnects `openmipcd` and blocks further northbound RPCs and unsolicited event forwarding. All link drops, malformed MIPC/DJSC frames, unexpected `SCM_RIGHTS` fds, and timeouts fail closed without touching stock RIL.
