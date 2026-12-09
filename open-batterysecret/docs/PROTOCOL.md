**English** | [简体中文](PROTOCOL.zh-CN.md)

# XRING O1 Charging Auth and Generic PPS Independent Protocol Specification

This document describes the Linux/HarmonyOS kernel sysfs ABI and charging
authentication state machine implemented by `open-batterysecret` for Xiaomi
XRING O1 (`dijun`) MCA charging drivers (`mca_strategy_fg`, `mca_pd_auth`,
`ex_pd_protocol`, `tcpci_core`, `mca_charger_thermal`, `mca_strategy_quickchg`).

All protocol details below are derived strictly from open-source kernel driver
interfaces and independent control-flow verification. Zero proprietary key
material is stored or reproduced anywhere in this repository.

## 1. Sysfs Interface Map

| Subsystem | Sysfs Path | Access | Semantics |
| --- | --- | --- | --- |
| Fuelgauge | `/sys/class/xm_power/fuelgauge/strategy_fg/authentic` | RW | `0` unverified, `1` verified (required for wired quickchg and 50W wireless) |
| Fuelgauge | `/sys/class/xm_power/fuelgauge/strategy_fg/verify_digest` | RW | Write 64-hex (32B) random challenge; read 64-hex (32B) BQ27Z561 HMAC-SHA256 digest after ~450ms |
| Fuelgauge | `/sys/class/xm_power/fuelgauge/strategy_fg/verify_slave_flag` | WO | `0` selects master cell fuelgauge |
| Sub-PMIC | `/sys/class/subpmic-battery/adapter_online` | RO | `0`/`1` wired adapter presence (fallback: `/sys/class/power_supply/usb/online`) |
| Sub-PMIC / USB | `/sys/class/power_supply/usb/real_type` | RO | Priority 1 wired adapter type when exported; strictly falls back on `ENOENT` only |
| Sub-PMIC | `/sys/class/subpmic-battery/real_type` | RO | Priority 2 OS4 sub-PMIC fine-grained type (`Unknown`, `SDP`, `DCP`, `USB_PD`, `PD_PPS`, `USB_PD_PPS`); strictly falls back on `ENOENT` only |
| USB PSY | `/sys/class/power_supply/usb/type` | RO | Priority 3 lossless fallback when both `real_type` nodes return `ENOENT` (XRING O1 6.18.32 standard node: `USB_PD`, `USB_PD_PPS`, `USB_HVDCP`, `USB_DCP`, `USB`) |
| Battery PSY | `/sys/class/power_supply/battery/capacity` | RO | Optional Fail-Closed high-SOC guardrail (`--max-soc N`, e.g. `>70%` ceiling) blocking new unlocks without ever dropping an active 45W-80W OCP thermal guard |
| Wireless | `/sys/class/power_supply/wireless/online` | RO | `0`/`1` wireless pad presence |
| PD Auth | `/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid` | RO | Hex SVID (`2717` / `0x2717` for Xiaomi proprietary adapters) |
| PD Auth | `/sys/class/xm_power/typec/strategy_pd_auth/adapter_id` | RO | 8-hex (`%08x`) 32-bit adapter ID |
| PD Auth | `/sys/class/xm_power/typec/strategy_pd_auth/current_state` | RO | `SNK_Ready`, `SRC_Ready`, `UNKNOWN`, or transient states |
| PD Auth | `/sys/class/xm_power/typec/strategy_pd_auth/is_pd_adapter` | RO | `true` / `false` |
| PD Auth | `/sys/class/xm_power/typec/strategy_pd_auth/verify_process` | RW | `1` during active UVDM auth; writing `0` emits `MCA_EVENT_CHARGE_VERIFY_PROCESS_END` |
| PD Auth | `/sys/class/xm_power/typec/strategy_pd_auth/verified` | RW | `1` triggers `pd_get_cap(XM_PD_APDO_REGAIN)` and unlocks `DIV_4` / 90W APDO |
| PD Auth | `/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd` | RW | Request `"<cmd>,<payload>"`; poll read returns `"<cmd>,<payload>"`, `"<cmd+100>,Null"` (NAK), or `"0,..."` (disconnect) |
| Type-C | `/sys/class/typec/port0/data_role` | RW | `[host] device` or `host [device]`; daemon ONLY requests `host` on `0x2717` `SNK_Ready`, NEVER writes `device` |
| TCPC | `/sys/class/tcpc/type_c_port0/caps_info` | RO | Kernel-rendered remote PDO/APDO table (`type vmin vmax ioper`, `type == 3` is PPS APDO) |
| Thermal | `/sys/class/xm_power/charger/charger_thermal/wired_chg_curr` | RW | Thermal voter FCC limit in microamps (`uA`); `0` clears vote |

## 2. Fuelgauge Authentication (`authentic = 1`)

- At daemon startup (and lazily on charging events if initial probe was deferred):
  1. Read `strategy_fg/authentic`. If already `1`, latch `fg_auth_done = true` with zero writes.
  2. In `auto` mode with no external `fg_key` loaded (or in `soft` mode), write `1` directly to `strategy_fg/authentic`.
  3. When an external `fg_key` is loaded (or in `strict` mode), run up to 4 rounds of 32-byte random challenge via `verify_digest`, compute `RFC 2104 HMAC-SHA256(fg_key, challenge_32B)`, compare in constant time (`obs_ct_memcmp`), and write `authentic = 1` on match (or `0` on failure).
- Latching `authentic = 1` immediately satisfies both `mca_strategy_quickchg` (wired) and `mca_strategy_wireless` (50W wireless charging).

## 3. Event Loop and Zero Deep-Sleep Wakeup Contract

- `open-batterysecret` opens a non-blocking `NETLINK_KOBJECT_UEVENT` socket (`nl_groups = 1`) and a self-pipe for `SIGINT`/`SIGTERM`/`SIGUSR1`.
- When idle (`debounce_armed == false`), the main loop blocks indefinitely in `poll(pfds, 2, -1)`.
- If the kernel drops a uevent burst (`POLLERR` / `ENOBUFS`), the loop clears `SO_ERROR`, schedules one bounded resync pass, and returns cleanly to `poll(-1)` without spin-looping.
- Incoming uevents are filtered strictly in memory before arming the edge debounce timer (default `80ms`, bounded anti-starvation ceiling `max(4 * debounce_ms, 500ms)`):
  - Accepted: `SUBSYSTEM=typec`, `SUBSYSTEM=tcpc`, `SUBSYSTEM=xm_power`, `DATA_ROLE=ufp|dfp`, `POWER_SUPPLY_NAME=usb|wireless|ac|pd|subpmic-battery`, matching `DEVPATH`, or `ACTION=add|bind` on `POWER_SUPPLY_NAME=battery`.
  - Ignored (checked after scanning all fields so `mca_business_battery` / `subpmic` `DEVPATH` entries never bypass the filter): routine `ACTION=change` ticks on `POWER_SUPPLY_NAME=battery` and unrelated subsystems (`drm`, `input`, `net`, etc.).
- Per-wakeup `recv()` draining is bounded to 256 messages so bursts or `ENOBUFS` cannot starve `SIGTERM` or the debounce ceiling.
- Result: during steady-state charging or unplugged deep sleep, the daemon performs **zero** periodic wakeups and **zero** sysfs reads/writes.

## 4. Xiaomi Original 90W Adapter (`adapter_svid == 0x2717`) UVDM Handshake

### 4.1 Wire Sequence and Critical Clarification

Independent instruction verification of the `request_vdm_cmd` handler confirms
the exact payload order and 20-byte HMAC input layout:

| Step | UVDM Cmd | Host Write (`request_vdm_cmd`) | Timeout | Kernel Readback / Action |
| --- | --- | --- | --- | --- |
| 0 | Guard | `verify_process = 1` | - | Bounded active wait for `current_state == "SNK_Ready"` (aborting immediately on `SRC_Ready`/`UNKNOWN`/unplug); if `verified == 1` with completed UVDM (`cmd=6/7`), latches `MI_ALREADY_VERIFIED` without disturbing active 90W charging; optional `data_role = "host"` ONLY when `svid == 0x2717 && current_state == "SNK_Ready"` |
| 1 | `1` (`CHARGER_VERSION`) | `1,null` | 500ms | Telemetry read (continue on soft timeout/NAK) |
| 2 | `2` (`CHARGER_TEMP`) | `2,null` | 500ms | Telemetry read (continue on soft timeout/NAK) |
| 3 | `3` (`CHARGER_VOLTAGE`) | `3,null` | 500ms | Telemetry read (continue on soft timeout/NAK) |
| 4 | `4` (`SESSION_SEED`) | `4,<32hex session_seed>` | 1500ms | Host sends 16B `session_seed` (external slot seed or random probe seed); kernel replies `4,Null` (ACK) or `104,Null` (NAK) |
| 5 | `5` (`AUTHENTICATION`) | `5,<32hex random_challenge>` | 1500ms | Host sends 16B random challenge; kernel replies `5,<32hex adapter_auth>` (first 16B of adapter digest) |
| 5b | Verify | Local HMAC-SHA256 | - | Build 20B message `challenge_16B (wire order) \|\| adapter_id_be_4B` (verified against `.text` `0x5ee8..0x6038`, `0x6298`, `0x5584..0x5790`: `0xc334` holds the `cmd=5` random challenge, `rev32` restores wire byte order, and 4B BE `adapter_id` is appended); compute `HMAC-SHA256(key[slot], 32, msg_20B, 20)` and constant-time compare `hmac[0..15]` against `adapter_auth[0..15]` |
| 6 | `8` (`REVERSE_AUTHEN`) | Skipped on `dijun` | 1000ms | `dijun` sets `reverse_authentication = 0` by default; optional `--reverse-auth` requires an external PD key (fails closed otherwise) and follows stock order `cmd=6 (1000ms) -> cmd=8 (1000ms, verify reply "8,1") -> cmd=7 (500ms)` |
| 7 | `7` (`REMOVE_COMPENSATION`) | `7,01000000` | 500ms | Pure plaintext cable impedance compensation release |
| 8 | `6` (`VERIFIED`) | `6,01000000` | 500ms | Pure plaintext adapter unlock command (fail-closed on `106,Null` NAK) |
| 9 | Commit | `verify_process = 0` THEN `verified = 1` | - | **Strict order required** (see Section 4.2) |

### 4.2 Critical Ordering Rule (`ex_pd_protocol`)

In `ex_pd_protocol`, writing `verified = 1` invokes `pd_set_usbpd_verifed(1)` ->
`pd_get_cap(info, XM_PD_APDO_REGAIN)`. That kernel helper immediately returns
`-1` whenever `info->verify_process != 0`. Therefore, `open-batterysecret`
ALWAYS writes `verify_process = 0` strictly BEFORE writing `verified = 1`.

### 4.3 Zero-Key One-Way Probe Mode

Because `dijun` skips `cmd=8` (`reverse_authentication == 0`), the host never
needs to prove possession of the HMAC key back to the adapter in steps 5-8;
the only open hardware question on a given charger revision is whether the
adapter validates `cmd=4`'s 16B `session_seed` against an internal allowlist.
With `--probe-zero-key` (default when no `pd_slot` is loaded), `open-batterysecret`
sends a random 16B seed at `cmd=4`:
- If the charger ACKs `cmd=4` and `cmd=5`, steps 7 and 8 send pure plaintext
  `"7,01000000"` and `"6,01000000"`, unlocking 90W without any keyfile.
- If the charger returns `104,Null` (NAK at `cmd=4`), the daemon immediately
  aborts cleanly (`OBS_ACT_MI_VDM_CMD4_NAK`, `verify_process = 0`, `verified = 0`)
  so the user knows an external locally extracted keyfile is required.

## 5. Third-Party Generic PPS Unlock and OCP Safety Guardrails

Triggered strictly when `wired == 1`, `adapter_svid != 0x2717`, and
`verify_process == 0`:

1. **Zero-spam APDO parsing**: reads `/sys/class/tcpc/type_c_port0/caps_info`
   and parses `remote_src_cap` lines with `type == 3` (`TCPM_POWER_CAP_VAL_TYPE_AUGMENT`),
   classifying independently per kernel `mca_quick_charger.h`:
   - `DIV_4` APDO: `max_mv >= 18000` and `min_mv <= 12000`
   - `DIV_2` APDO: `max_mv >= 9000` and `min_mv <= 6000`
2. **100W/140W 5A-class generic PPS (`div4_max_ma >= 4200`, `div4_max_w >= 45W`)**:
   Writes `verify_process = 0` then `verified = 1` with zero thermal cap override,
   enabling full `DIV_4` charging.
3. **45W-80W generic PPS (`3000 <= div4_max_ma < 4200`, `div4_max_w >= 45W`)**:
   In `mca_strategy_quickchg`, `DIV_4` adds `ibus_compensation = 200mA` on top
   of `cur_max / 4`. Without an FCC reduction, a 65W (`3250mA`) adapter is drawn
   at `3250 + 200 = 3450mA`, tripping adapter OCP.
   - `open-batterysecret` computes:
     `guarded_fcc_ma = clamp(max_adp_curr_ma * 4 - 800, 2000, 15600)`
     (so `ibus = guarded_fcc_ma / 4 + 200 = max_adp_curr_ma`, zero OCP).
   - Writes `guarded_fcc_ma * 1000` uA to
     `/sys/class/xm_power/charger/charger_thermal/wired_chg_curr` **before**
     `verified = 1`.
   - **Stricter-cap invariant & kernel `sic_init_fcc` survival**: if `wired_chg_curr`
     already holds a positive value `<= target_ua` before `verified = 1`, it is NEVER raised.
     However, if kernel `mca_charger_thermal` subsequently raises `sic_init_fcc` above
     `target_ua` after `MCA_EVENT_CHARGE_TYPE_CHANGE(PD_VERIFY)` (e.g. `6600mA -> 15600mA`),
     the daemon re-enforces `target_ua` immediately post-`verified = 1` and on subsequent
     charging uevents without ever raising a real stricter thermal cap.
   - **Fail-safe & rollback**: if writing `wired_chg_curr` fails, the daemon refuses to
     promote to `DIV_4` and safely unblocks `DIV_2` instead; if writing `verified = 1`
     subsequently fails, the applied thermal cap is rolled back immediately.
   - **Restart resilience**: if the daemon restarts while a 45W-80W generic PPS charger
     is already marked `verified = 1`, it still enforces the `-800mA` FCC thermal cap.
   - **Clean restore**: on USB disconnect (if `wired_chg_curr` still equals our
     applied value), always writes `0` to clear `sic_chg_curr` cleanly rather than
     persisting a stale pre-auth kernel `sic_init_fcc`.
4. **11V/5A `DIV_2`-only generic PPS (or `< 3000mA` 20V PPS)**:
   Keeps `verified = 0` and actively writes `verify_process = 0` so the kernel
   receives `MCA_EVENT_CHARGE_VERIFY_PROCESS_END` immediately instead of stalling
   at 18W Buck.
5. **Late negotiation upgrade**:
   If an adapter initially enumerates as `USB_PD`/`PD` or `DIV_2` (or prematurely enters
   generic PPS before `Discover SVIDs` exposes `0x2717` or before `caps_info` populates
   `DIV_4` APDOs), a subsequent uevent cleanly releases any temporary generic-PPS OCP
   guard and runs the upgraded `0x2717` or `DIV_4` state machine.
