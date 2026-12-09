**English** | [简体中文](README.zh-CN.md)

# modem-gpl2: Independent MTK T800 5G Host Control-Plane Daemons (Stations U-4a + U-4c)

License: **`GPL-2.0-only`** (see independent full license text in [`LICENSE`](LICENSE)).

This directory is a strictly license-isolated **mere-aggregation** boundary inside `xiaomi-xring-o1-user-drivers`. It provides five standalone C11 executables replacing the proprietary host control-plane daemons, 8.71 MB userspace RIL/MIPC stack, HarmonyOS HRil protocol bridge, and XCAP/VoWiFi (`WFC_*` + ePDG IKEv2) control logic for the flashless MediaTek T800 PCIe 5G thin-modem paired with Xiaomi XRING O1 (driven by the open-source `mtk_pcie_wwan.ko` kernel module):

| Executable | Replaces (OS4.0.5.0) | Kernel Endpoints | IPC Socket (Apache-2.0 Boundary) |
| :--- | :--- | :--- | :--- |
| **`openmipcd`** | `libmipc.so` + `libmtkmipc-ril.so` + `libmtk-ril.so` + `mtkfusionrild` | `/dev/wwanD0MIPC4` (alt `MIPC2`) | `/dev/unix/socket/dijun/openmipc.sock` (`SOCK_SEQPACKET`, magic `0x4F4D4950`) |
| **`openthinmdd`** | `mtk_thinmd` + `md_rfs` + `mtk_remotefsd` | `/dev/wwan_pwrctl`, `/dev/wwanD0BromDownload`, `/dev/wwanD0FWDownload`, `/dev/wwanD0MDRFS`, `/dev/wwanD0SAPRFS` | `/dev/unix/socket/dijun/openthinmd.sock` (`SOCK_SEQPACKET`, magic `0x4F544D44`) |
| **`openspeechcccid`** | `SpeechMessengerNormal` / `SpeechDriverNormal` / `mipc_worker_thread` inside `libaudioserviceimpl.so` | `/dev/wwanD0AUD`, `/dev/wwanD0Speech`, `/dev/wwanD0MIPC6` | `/dev/unix/socket/dijun/openspeech.sock` (`SOCK_SEQPACKET`, magic `0x4F535043`) |
| **`xring-wfc-xcap-ctl`** | Ut XCAP `simservs` + VoWiFi `WFC_*` / ePDG control plane (`ImsService.apk` / `XrImsService.apk`) | None directly (pure control plane & IPC client) | Relays `WFC_*` MIPC frames via `openmipcd` `SOCK_SEQPACKET` (`0x4F4D4950`) |
| **`openmipc-hril-bridge`** | HarmonyOS HRil <-> OpenMIPC business adapter (`openmipc_hril_adapter.c`, mere-aggregation standalone PIE; never `.so`/`.a`) | None directly (IPC bridge + CLI) | Northbound `/dev/unix/socket/dijun/openmipc_hril.v1` (`24B DJSC`, `subsys=5`); Southbound `openmipc.sock` (`0x4F4D4950`) |

> Note: On-chip encrypted baseband firmware partitions (`sap_{a,b}`, `modem_{a,b}`) remain untouched, read-only hardware firmware images on independent UFS GPT partitions. **RCS production gateway authentication** is externally gated by carrier-provisioned mutual TLS certificates and terminal whitelists and is explicitly out of scope for open-source replacement. Zero proprietary binaries, zero OEM keys, and zero device PII (IMEI/IMSI/ICCID/phone/SN) exist in this repository.

## Mandatory Mere-Aggregation & Security Contract

1. **Independent License**: Every source, header, script, and Makefile inside `modem-gpl2/` carries `SPDX-License-Identifier: GPL-2.0-only` with the complete GNU GPL v2 text in `modem-gpl2/LICENSE`.
2. **Executables Only (Zero Cross-Linking)**: `modem-gpl2/` compiles strictly into standalone PIE executables. It never emits `.so` or `.a` libraries, and no `Apache-2.0`/`MIT` source outside `modem-gpl2/` may `#include` headers from or link against `modem-gpl2/`. Enforced mechanically by `../scripts/check_repo_hygiene.py`.
3. **IPC-Only Boundary**: Non-GPL components (e.g. HarmonyOS `riladapter_host` / `audio_host` bridges) communicate strictly over `AF_UNIX` `SOCK_SEQPACKET` sockets verified with `SO_PEERCRED`.
4. **Hardened Runtime Invariants**:
   - Steady-state **`poll(-1)`** event loops with zero periodic timers and zero deep-sleep wakeups;
   - **`fchmod=0`, `chmod=0`, `obj_abort=0` (`elf_abort=0` on `ohos-aarch64` & `linux-x86_64`), `__assert_fail=0`, `TEXTREL=0`, `RWX=0`, `FULL RELRO`, `BIND_NOW`**, `BTI+PAC` & `__emutls_get_address=0` on `aarch64-linux-ohos` musl PIE;
   - Compile-time `_Static_assert` locks on every wire protocol struct size and field offset;
   - Strict RFS path traversal jail: TOCTOU-free fd-anchored `openat(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` walk denying all symlinks, `.`, `..`, embedded NUL, control bytes, prefix escapes, strict `MD_RFS` vs `SAP_RFS` handle domain isolation, `O_TRUNC` deferred until `S_ISREG` verification (rejecting `O_RDONLY|O_TRUNC`), and returning `-EPERM` for `OP_CHMOD`.

## Protocol Specification & OS4.0.5.0 Machine-Code Errata

See [`docs/PROTOCOL.md`](docs/PROTOCOL.md) (U-4a core wire protocol) and [`docs/XCAP-VOWIFI-PROTOCOL.md`](docs/XCAP-VOWIFI-PROTOCOL.md) (U-4c XCAP + VoWiFi/IKEv2 protocol, provenance tags, and RCS boundary) for byte-level wire definitions and machine-code findings directly verified against OS4.0.5.0 `vendor.img`, including:
- `libmipc.so` `len == 0` 16-byte array-index TLV encoding and our fix for the OEM OOB read at `0x127b4`;
- `wwanD0MDRFS` `PORT_F_RAW_DATA` 20-byte CCCI+`op_id` framing, `0x0D80` fragmentation, 15-bit sequence wrap at `0x8000`, and `nv_preload.fw` magic `0xA5A5B4B4`;
- `wwanD0SAPRFS` `0x12345678` 12-byte header + 8-byte TLV framing (nested `type == 0x10`);
- `SpeechMessengerNormal` anti-silence CCCI protocol (`0x0D80` wire MTU, `0x2005` TX channel, `0xA2A2` payload sync, `0xBABA` sAP sync, `0x2Fxx <-> 0xAFxx` ACK pairing, `0xAF75` codec bitfield, `0xAF90` alive, `0xAFA0` reset);
- `xcap_core.c` pure C11 iterative XXE-free 3GPP TS 24.623 `simservs` XML engine (CDIV CFU/CFB/CFNRy/CFNRc, CW, OIP/OIR, TIP/TIR, ICB/OCB), RFC 4825 XCAP URI percent-encoding codec, RFC 7616/2617 HTTP Digest + 3GPP TS 33.222 GBA-U auth machine, and RFC 7232 ETag optimistic locking (compiled strictly inside standalone PIE `xring-wfc-xcap-ctl`, never as `.so`/`.a`);
- `vowifi_core.c` 10-state thread-safe VoWiFi (`WFC_*`) FSM (RSSI hysteresis, dwell timer, airplane mode VoWiFi, SOS ePDG fallback, NAT-T keepalive, DPD exponential backoff), RFC 7296 28-byte IKEv2 header/payload codec (Critical-bit `-ENOTSUP`, `SPI=0`, `SK`-last), XFRM control-plane SA descriptor, and MIPC `WFC_*` (`0x0B00..0x0B09` / `0x4B00..0x4B03`) bridge.

## Quick Verification

```sh
# Build standalone host executables and run both unit/fuzz suites
make -C modem-gpl2 host test

# Run full offline L1 (6-mode + pattern-init + 5x TSan + 20k fuzz) +
# L2 (4-target R1==R2 + ELF + hygiene + negative GPL mutations + DCO) +
# L3 (U-4a dual E2E + U-4c 3-CLI golden replay + live openmipcd IPC) gate
python3 -B modem-gpl2/scripts/build_and_verify_modem.py --out-dir ../outputs/xring-o1-open-modem-u4c-20261204
```
