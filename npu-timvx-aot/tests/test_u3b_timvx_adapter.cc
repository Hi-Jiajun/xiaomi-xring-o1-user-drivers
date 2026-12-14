/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * test_u3b_timvx_adapter.cc - 3-mode (O2 / ASAN+UBSAN / TSAN) unit &
 * concurrency test suite for pure open-source zero-OpenVX XringNnrtPlatform:
 *  - Proves P0-5 GetOutputs() fix (returns output_handles_, not input_handles_)
 *  - Proves P0-5 ImportDmaBufTensor() zero-copy binding, guard_4k=true,
 *    fd>=16 dup lifting, W/W & R/W overlap rejection, R/R sharing
 *  - Proves P0-6 external SHA-256 sidecar verification & in-place XCRC rejection
 *  - Proves 100% idle power/wakelock release & fd_delta == 0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "tim_vx_xring_nnrt_adapter.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>
#include <vector>

using namespace tim::vx;
using namespace tim::vx::platform;

static uint32_t g_checks = 0u;
static uint32_t g_fails = 0u;

#define CHECK(cond, msg) do {                                            \
    g_checks++;                                                          \
    if (!(cond)) {                                                       \
        g_fails++;                                                       \
        std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
    }                                                                    \
} while (0)

static int CountOpenFds() {
  DIR* d = opendir("/proc/self/fd");
  if (!d) return -1;
  int cnt = 0;
  struct dirent* de;
  while ((de = readdir(d)) != nullptr) {
    if (de->d_name[0] != '.') cnt++;
  }
  closedir(d);
  return cnt;
}

static void WriteLe32(uint8_t* p, uint32_t v) {
  p[0] = static_cast<uint8_t>(v & 0xFFu);
  p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
  p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
  p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

static std::vector<char> MakeMetadataOnlyVpmn(uint32_t n_in, uint32_t n_out, bool embed_xcrc,
                                              std::string* out_sha256_hex) {
  struct xring_npu_nbg_synth_tensor ins[2];
  struct xring_npu_nbg_synth_tensor outs[2];
  std::memset(ins, 0, sizeof(ins));
  std::memset(outs, 0, sizeof(outs));

  for (uint32_t i = 0; i < n_in; ++i) {
    ins[i].dim_count = 4u;
    ins[i].dims[0] = 16u; ins[i].dims[1] = 16u; ins[i].dims[2] = 4u; ins[i].dims[3] = 1u;
    ins[i].format = XRING_NPU_FMT_FP16;
    ins[i].quant_format = XRING_NPU_QUANT_NONE;
    ins[i].scale_f32_bits = 0x3F800000u;
    std::snprintf(ins[i].name, sizeof(ins[i].name), "in_%u", i);
  }
  for (uint32_t i = 0; i < n_out; ++i) {
    outs[i].dim_count = 4u;
    outs[i].dims[0] = 16u; outs[i].dims[1] = 16u; outs[i].dims[2] = 4u; outs[i].dims[3] = 1u;
    outs[i].format = XRING_NPU_FMT_FP16;
    outs[i].quant_format = XRING_NPU_QUANT_NONE;
    outs[i].scale_f32_bits = 0x3F800000u;
    std::snprintf(outs[i].name, sizeof(outs[i].name), "out_%u", i);
  }

  struct xring_npu_nbg_synth_spec spec;
  std::memset(&spec, 0, sizeof(spec));
  spec.network_name = "timvx_meta_stub";
  spec.hw_target = XRING_NPU_NBG_HW_TARGET_O1;
  spec.core_count = 6u;
  spec.vip_sram_size = 65536u;
  spec.pool_size = 4096u;
  spec.pool_align = 64u;
  spec.layer_count = 1u;
  spec.op_count = 1u;
  spec.input_count = n_in;
  spec.output_count = n_out;
  spec.inputs = ins;
  spec.outputs = outs;
  spec.cmd_payload_bytes = 64u;
  spec.embed_xcrc = embed_xcrc;

  uint8_t* raw = nullptr;
  size_t raw_len = 0u;
  int rc = xring_npu_nbg_synth(&spec, &raw, &raw_len);
  std::vector<char> out;
  if (rc == 0 && raw && raw_len > 0u) {
    out.assign(reinterpret_cast<const char*>(raw),
               reinterpret_cast<const char*>(raw) + raw_len);
    if (out_sha256_hex) {
      uint8_t d[32];
      char hex[65];
      xring_npu_sha256(raw, raw_len, d);
      xring_npu_hex_encode(d, 32u, hex, sizeof(hex));
      *out_sha256_hex = std::string(hex);
    }
    xring_npu_free(raw);
  }
  return out;
}

/* Build a real executable VPMN v0x00010021 NBG compatible with VIP9000 linker & NTD/PatchIO. */
static std::vector<char> MakeCleanVpmn(uint32_t n_in, uint32_t n_out, bool embed_xcrc,
                                       std::string* out_sha256_hex) {
  const uint32_t cores = 2u;
  const uint32_t sec_cnt = 36u;
  const uint32_t hdr_sz = 0x178u + sec_cnt * 8u;
  const uint32_t io_sz = XRING_NPU_NBG_IO_ENTRY_BYTES;
  const uint32_t op_cnt = 4u;
  const uint32_t op_sz = op_cnt * 32u;
  const uint32_t sync_sz = 16u + (cores - 1u) * 32u;
  const uint32_t nn_cmd_sz = 64u;
  const uint32_t sh_cmd_sz = 128u + sync_sz;
  const uint32_t state_tbl_sz = 16u;
  const uint32_t state_data_sz = nn_cmd_sz + sh_cmd_sz;
  const uint32_t nn_data_sz = 192u;
  const uint32_t sh_op_sz = 8u;
  const uint32_t sh_tbl_sz = 8u;
  const uint32_t sh_code_sz = 64u;
  const uint32_t nn_patches = 3u;
  const uint32_t sh_patches = 1u + n_in + n_out + 2u;
  const uint32_t patch_sz = (nn_patches + sh_patches) * 40u;
  const uint32_t total = hdr_sz + (n_in + n_out) * io_sz + op_sz + nn_data_sz +
                         sh_op_sz + patch_sz + sh_code_sz + state_data_sz +
                         sh_tbl_sz + state_tbl_sz;
  std::vector<uint8_t> buf(total, 0u);
  uint32_t off = hdr_sz;

  WriteLe32(buf.data() + 0x000u, XRING_NPU_NBG_MAGIC_LE);
  WriteLe32(buf.data() + 0x004u, XRING_NPU_NBG_VERSION_O1_33);
  WriteLe32(buf.data() + 0x008u, XRING_NPU_NBG_HW_TARGET_O1);
  std::memcpy(buf.data() + 0x00Cu, "timvx_adapter_exec", 18u);
  WriteLe32(buf.data() + 0x04Cu, 0u);
  WriteLe32(buf.data() + 0x050u, op_cnt);
  WriteLe32(buf.data() + 0x054u, n_in);
  WriteLe32(buf.data() + 0x058u, n_out);
  WriteLe32(buf.data() + 0x05Cu, 0x03F93027u);
  WriteLe32(buf.data() + 0x060u, 1u);
  WriteLe32(buf.data() + 0x064u, 0x00080200u | cores);
  WriteLe32(buf.data() + 0x15Cu, 0u);
  WriteLe32(buf.data() + 0x160u, 64u);
  WriteLe32(buf.data() + 0x174u, 65536u);

  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_INPUTS * 8u, off);
  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_INPUTS * 8u + 4u, n_in * io_sz);
  for (uint32_t k = 0; k < n_in; ++k) {
    uint8_t* io = buf.data() + off;
    WriteLe32(io + 0x00u, 4u);
    WriteLe32(io + 0x04u, 16u); WriteLe32(io + 0x08u, 16u);
    WriteLe32(io + 0x0Cu, 4u);  WriteLe32(io + 0x10u, 1u);
    WriteLe32(io + 0x1Cu, XRING_NPU_FMT_FP16);
    std::snprintf(reinterpret_cast<char*>(io + 0x34u), XRING_NPU_NBG_NAME_LEN, "in_%u", k);
    off += io_sz;
  }

  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_OUTPUTS * 8u, off);
  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_OUTPUTS * 8u + 4u, n_out * io_sz);
  for (uint32_t k = 0; k < n_out; ++k) {
    uint8_t* io = buf.data() + off;
    WriteLe32(io + 0x00u, 4u);
    WriteLe32(io + 0x04u, 16u); WriteLe32(io + 0x08u, 16u);
    WriteLe32(io + 0x0Cu, 4u);  WriteLe32(io + 0x10u, 1u);
    WriteLe32(io + 0x1Cu, XRING_NPU_FMT_FP16);
    std::snprintf(reinterpret_cast<char*>(io + 0x34u), XRING_NPU_NBG_NAME_LEN, "out_%u", k);
    off += io_sz;
  }

  uint32_t op_off = off;
  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_OPERATIONS * 8u, op_off);
  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_OPERATIONS * 8u + 4u, op_sz);
  off += op_sz;

  uint32_t s_nn = off;
  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_NN_OP_DATA * 8u, s_nn);
  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_NN_OP_DATA * 8u + 4u, nn_data_sz);
  WriteLe32(buf.data() + s_nn + 0x18u, 0x44000000u);
  WriteLe32(buf.data() + s_nn + 0x1Cu, 0x88000000u);
  off += nn_data_sz;

  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_SH_OP_DATA * 8u, off);
  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_SH_OP_DATA * 8u + 4u, sh_op_sz);
  off += sh_op_sz;

  uint32_t p_off = off;
  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_PATCH_DATA_TABLE * 8u, p_off);
  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_PATCH_DATA_TABLE * 8u + 4u, patch_sz);
  off += patch_sz;

  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_DATA * 8u, off);
  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_DATA * 8u + 4u, sh_code_sz);
  std::memset(buf.data() + off, 0x2A, sh_code_sz);
  off += sh_code_sz;

  uint32_t s_st = off;
  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_DYNA_STATES_DATA * 8u, s_st);
  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_DYNA_STATES_DATA * 8u + 4u, state_data_sz);
  WriteLe32(buf.data() + s_st + 0x00u, 0x08010E00u);
  WriteLe32(buf.data() + s_st + 0x0Cu, 0x00000005u);
  WriteLe32(buf.data() + s_st + nn_cmd_sz + 0x00u, 0x08010E04u);
  {
    uint32_t cids[XRING_NPU_VIP_MAX_CORES] = {0u, 1u, 0u, 0u, 0u, 0u, 0u, 0u};
    uint32_t built_sz = 0u;
    (void)xring_npu_vip_build_multivip_sync(cids, cores,
                                            buf.data() + s_st + nn_cmd_sz + 128u,
                                            sync_sz, &built_sz);
  }
  off += state_data_sz;

  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_TABLE * 8u, off);
  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_SH_INSTR_TABLE * 8u + 4u, sh_tbl_sz);
  WriteLe32(buf.data() + off + 0u, 0u);
  WriteLe32(buf.data() + off + 4u, sh_code_sz);
  off += sh_tbl_sz;

  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_STATES_TABLE * 8u, off);
  WriteLe32(buf.data() + 0x178u + XRING_NPU_NBG_SEC_STATES_TABLE * 8u + 4u, state_tbl_sz);
  WriteLe32(buf.data() + off + 0u, 0u);
  WriteLe32(buf.data() + off + 4u, nn_cmd_sz);
  WriteLe32(buf.data() + off + 8u, nn_cmd_sz);
  WriteLe32(buf.data() + off + 12u, sh_cmd_sz);
  off += state_tbl_sz;

  uint32_t pi = 0u;
  auto emit_patch = [&](uint32_t dt, uint32_t doff, uint32_t st, uint32_t idx, uint32_t soff, uint32_t xfm) {
    uint8_t* pp = buf.data() + p_off + pi * 40u;
    WriteLe32(pp + 0x00u, dt);
    WriteLe32(pp + 0x04u, doff);
    WriteLe32(pp + 0x08u, st);
    WriteLe32(pp + 0x0Cu, idx);
    WriteLe32(pp + 0x10u, soff);
    WriteLe32(pp + 0x14u, xfm);
    pi++;
  };
  emit_patch(XRING_NPU_VIP_DEST_MAIN_CMD, 0x0Cu, XRING_NPU_VIP_SRC_CMD_OR_SH, 0u, 0u, 1u);
  emit_patch(XRING_NPU_VIP_DEST_NN_CMD,   0x18u, XRING_NPU_VIP_SRC_INPUT,     0u, 0u, 1u);
  emit_patch(XRING_NPU_VIP_DEST_NN_CMD,   0x1Cu, XRING_NPU_VIP_SRC_OUTPUT,    0u, 0u, 1u);
  emit_patch(XRING_NPU_VIP_DEST_MAIN_CMD, 0x10u, XRING_NPU_VIP_SRC_CMD_OR_SH, 0u, 0u, 0u);
  for (uint32_t k = 0; k < n_in; ++k)
    emit_patch(XRING_NPU_VIP_DEST_MAIN_CMD, 0x20u + k * 4u, XRING_NPU_VIP_SRC_INPUT, k, 0u, 0u);
  for (uint32_t k = 0; k < n_out; ++k)
    emit_patch(XRING_NPU_VIP_DEST_MAIN_CMD, 0x40u + k * 4u, XRING_NPU_VIP_SRC_OUTPUT, k, 0u, 0u);
  emit_patch(XRING_NPU_VIP_DEST_MAIN_CMD, 0x00u, XRING_NPU_VIP_SRC_CHIP_SELECT, 0u, 0x08010E00u, 0u);
  emit_patch(XRING_NPU_VIP_DEST_MAIN_CMD, 128u,  XRING_NPU_VIP_SRC_MULTIVIP_SYNC, 0u, sync_sz, 0u);

  WriteLe32(buf.data() + op_off + 0u * 32u + 0x00u, XRING_NPU_VIP_OP_INIT);
  WriteLe32(buf.data() + op_off + 1u * 32u + 0x00u, XRING_NPU_VIP_OP_NN);
  WriteLe32(buf.data() + op_off + 1u * 32u + 0x0Cu, 0u);
  WriteLe32(buf.data() + op_off + 1u * 32u + 0x10u, 0u);
  WriteLe32(buf.data() + op_off + 1u * 32u + 0x14u, nn_patches);
  WriteLe32(buf.data() + op_off + 2u * 32u + 0x00u, XRING_NPU_VIP_OP_SH);
  WriteLe32(buf.data() + op_off + 2u * 32u + 0x0Cu, 1u);
  WriteLe32(buf.data() + op_off + 2u * 32u + 0x10u, nn_patches);
  WriteLe32(buf.data() + op_off + 2u * 32u + 0x14u, sh_patches);
  WriteLe32(buf.data() + op_off + 3u * 32u + 0x00u, XRING_NPU_VIP_OP_END);

  if (embed_xcrc) {
    WriteLe32(buf.data() + XRING_NPU_NBG_XCRC_MAGIC_OFF, XRING_NPU_NBG_XCRC_MAGIC_LE);
    WriteLe32(buf.data() + XRING_NPU_NBG_XCRC_VALUE_OFF, 0u);
    uint32_t c = xring_npu_crc32(buf.data(), buf.size());
    WriteLe32(buf.data() + XRING_NPU_NBG_XCRC_VALUE_OFF, c);
  }

  if (out_sha256_hex) {
    uint8_t d[32];
    char hex[65];
    xring_npu_sha256(buf.data(), buf.size(), d);
    xring_npu_hex_encode(d, 32u, hex, sizeof(hex));
    *out_sha256_hex = std::string(hex);
  }
  return std::vector<char>(reinterpret_cast<const char*>(buf.data()),
                           reinterpret_cast<const char*>(buf.data()) + buf.size());
}

static void TestCoreAdapterAndBugs() {
  struct xring_npu_mock_dev mock;
  struct xring_npu_dev_ops ops;
  struct xring_npu_session_cfg cfg;

  CHECK(xring_npu_mock_dev_init(&mock) == 0, "mock dev init");
  xring_npu_mock_dev_ops(&mock, &ops);
  std::memset(&cfg, 0, sizeof(cfg));
  cfg.ops = &ops;
  cfg.idle_grace_ms = 1000u;

  /* 1. Upstream custom_ops.def exact 9 names & Fail-Closed op_id >= 212 */
  CHECK(std::strcmp(XringTimVxCustomOpName(203u), "CUSTOM_SOFTMAX") == 0, "op 203 CUSTOM_SOFTMAX");
  CHECK(std::strcmp(XringTimVxCustomOpName(204u), "CUSTOM_AINR_DENOISE_POSTPROCESS") == 0, "op 204");
  CHECK(std::strcmp(XringTimVxCustomOpName(211u), "CUSTOM_LETTERBOX") == 0, "op 211 CUSTOM_LETTERBOX");
  CHECK(XringTimVxCustomOpName(212u) == nullptr, "op 212 NULL");
  CHECK(XringTimVxOpSupported(0u) && XringTimVxOpSupported(202u) && XringTimVxOpSupported(211u),
        "ops 0..211 supported");
  CHECK(!XringTimVxOpSupported(212u), "op >= 212 Fail-Closed false");

  /* 2. P0-5 decoupled platform_dispatch::EnumerateDevices() + deep-copy safety against dangling stack ptr */
  {
    char stack_dev_root[64];
    std::strcpy(stack_dev_root, "/nonexistent_mock_dev");
    struct xring_npu_session_cfg scfg = cfg;
    scfg.dev_root = stack_dev_root;
    platform_dispatch::SetSessionConfigForEnumerate(&scfg);
    std::memset(stack_dev_root, 'X', sizeof(stack_dev_root));
  }
  auto devs = IDevice::Enumerate();
  CHECK(devs.size() == 1u && devs[0] != nullptr, "IDevice::Enumerate returns 1 XRING O1 device");
  CHECK(devs[0]->CoreCount() == 6u, "VIP9000 MP6 has 6 cores");

  auto xdev = std::static_pointer_cast<XringNnrtDevice>(devs[0]);
  struct xring_npu_nnrt_caps caps;
  CHECK(xdev->QueryCaps(&caps) && caps.vip_sram_bytes == XRING_NPU_VIP_SRAM_TOTAL_BYTES,
        "QueryCaps reports 10 MiB VIP-SRAM");

  auto exec_base = xdev->CreateExecutor(0, 6, nullptr);
  CHECK(exec_base != nullptr && exec_base->CoreCount() == 6u, "CreateExecutor(0, 6)");
  auto xexec = std::static_pointer_cast<XringNnrtExecutor>(exec_base);

  /* Zero-blob runtime refuses live OpenVX Compile() Fail-Closed */
  CHECK(xexec->Compile(nullptr) == nullptr && xexec->LastError() == -ENOSYS,
        "Compile() Fail-Closed -ENOSYS");
  CHECK(xexec->CompileToBinary(nullptr).empty() && xexec->LastError() == -ENOSYS,
        "CompileToBinary() Fail-Closed -ENOSYS");

  /* 3. P0-6 external SHA-256 sidecar check & in-place XCRC rejection */
  std::string sha_clean;
  auto bin_clean = MakeCleanVpmn(1u, 1u, false, &sha_clean);
  CHECK(!bin_clean.empty() && sha_clean.size() == 64u, "synth clean VPMN without XCRC");

  /* Forbidden in-place XCRC rejected BEFORE waking NPU hardware */
  std::string sha_xcrc;
  auto bin_xcrc = MakeCleanVpmn(1u, 1u, true, &sha_xcrc);
  CHECK(xexec->CreateExecutableWithSha256(bin_xcrc, sha_xcrc, 1u, 1u) == nullptr &&
        xexec->LastError() == -EBADMSG && !mock.powered_on,
        "P0-6 rejects in-place XCRC container with zero hardware wake");

  /* IO count mismatch rejected BEFORE waking NPU hardware */
  CHECK(xexec->CreateExecutableWithSha256(bin_clean, sha_clean, 2u, 1u) == nullptr &&
        xexec->LastError() == -EINVAL && !mock.powered_on,
        "IO count mismatch rejected before waking NPU hardware");

  /* Empty SHA-256 string MUST be rejected Fail-Closed by CreateExecutableWithSha256! */
  CHECK(xexec->CreateExecutableWithSha256(bin_clean, "", 1u, 1u) == nullptr &&
        xexec->LastError() == -EINVAL,
        "CreateExecutableWithSha256 rejects empty SHA-256 Fail-Closed");

  /* Wrong SHA-256 sidecar rejected */
  std::string bad_sha = sha_clean;
  bad_sha[0] = (bad_sha[0] == 'a') ? 'b' : 'a';
  CHECK(xexec->CreateExecutableWithSha256(bin_clean, bad_sha, 1u, 1u) == nullptr &&
        xexec->LastError() == -EBADMSG,
        "wrong SHA-256 sidecar rejected");

  /* 1-byte tampered binary rejected */
  auto bin_tampered = bin_clean;
  bin_tampered.back() ^= 0x01;
  CHECK(xexec->CreateExecutableWithSha256(bin_tampered, sha_clean, 1u, 1u) == nullptr &&
        xexec->LastError() == -EBADMSG,
        "1-byte tampered .nb rejected");

  /* Valid clean VPMN + valid external SHA-256 succeeds */
  auto exe_base = xexec->CreateExecutableWithSha256(bin_clean, sha_clean, 1u, 1u);
  CHECK(exe_base != nullptr, "CreateExecutableWithSha256 succeeds");
  auto xexe = std::static_pointer_cast<XringNnrtExecutable>(exe_base);

  /* ExportModelCache returns byte-exact clean container (+0x148..+0x14F == 0) */
  std::vector<char> exported;
  CHECK(xexe->ExportModelCache(exported) && exported == bin_clean,
        "ExportModelCache byte-exact without XCRC");

  /* 4. P0-5 ImportDmaBufTensor() with low OS fd (<16) lifting & GetOutputs() bug fix! */
  int pipe_in[2] = { -1, -1 };
  int pipe_out[2] = { -1, -1 };
  CHECK(pipe(pipe_in) == 0 && pipe(pipe_out) == 0, "create real OS fds for DMA-BUF lift test");

  TensorSpec in_spec(DataType::FLOAT16, {16u, 16u, 4u, 1u}, TensorAttribute::INPUT);
  TensorSpec out_spec(DataType::FLOAT16, {16u, 16u, 4u, 1u}, TensorAttribute::OUTPUT);
  DmaBufferDesc dm_in{ pipe_in[0] };
  DmaBufferDesc dm_out{ pipe_out[0] };

  auto h_in = xexe->ImportDmaBufTensor(in_spec, dm_in, 0u, 2048u, true);
  auto h_out = xexe->ImportDmaBufTensor(out_spec, dm_out, 0u, 2048u, true);
  CHECK(h_in != nullptr && h_out != nullptr, "ImportDmaBufTensor in/out succeed");

  auto xh_in = std::static_pointer_cast<XringNnrtDmaBufTensorHandle>(h_in);
  auto xh_out = std::static_pointer_cast<XringNnrtDmaBufTensorHandle>(h_out);
  CHECK(xh_in->IsZeroCopyDmaBuf() && xh_in->IsGuard4kEnabled(), "in handle zero-copy & guard_4k");
  {
    uint8_t dummy[16] = {0};
    CHECK(!xh_in->CopyDataToTensor(dummy, sizeof(dummy)), "RT-8 DMA-BUF CopyDataToTensor Fail-Closed false");
    CHECK(!xh_out->CopyDataFromTensor(dummy), "RT-8 DMA-BUF CopyDataFromTensor Fail-Closed false");
    TensorSpec bad_attr_spec(DataType::FLOAT16, {16u, 16u, 4u, 1u}, static_cast<TensorAttribute>(99u));
    CHECK(xexe->ImportDmaBufTensor(bad_attr_spec, dm_in, 0u, 2048u, false) == nullptr &&
          xexe->LastError() == -EINVAL, "RT-8 invalid TensorAttribute rejected in ImportDmaBufTensor");
    CHECK(xexe->AllocateTensor(bad_attr_spec) == nullptr && xexe->LastError() == -EINVAL,
          "AllocateTensor rejects invalid TensorAttribute");
    CHECK(xexe->AllocateTensor(in_spec, nullptr, XRING_NPU_NBG_MAX_TENSOR_BYTES + 4096u) == nullptr &&
          xexe->LastError() == -ENOMEM, "AllocateTensor caps size <= 256 MiB");
    /* Closed low fd (<16) MUST fail closed with -EBADF when lifting is enabled! */
    int tmp_p[2] = { -1, -1 };
    CHECK(pipe(tmp_p) == 0, "create temp pipe for closed-fd test");
    int closed_low = tmp_p[0];
    close(tmp_p[0]);
    close(tmp_p[1]);
    DmaBufferDesc dm_closed{ closed_low };
    if (closed_low < 16) {
      CHECK(xexe->ImportDmaBufTensor(in_spec, dm_closed, 0u, 2048u, true) == nullptr &&
            xexe->LastError() == -EBADF,
            "ImportDmaBufTensor rejects closed low fd Fail-Closed (-EBADF)");
    }
  }
  {
    class ForeignHandle : public ITensorHandle {
     public:
      bool CopyDataToTensor(const void*, uint32_t) override { return false; }
      bool CopyDataFromTensor(void*) override { return false; }
    };
    auto foreign = std::make_shared<ForeignHandle>();
    xexe->SetInputs({foreign});
    xexe->SetOutputs({h_out});
    CHECK(!xexe->Verify() && xexe->LastError() == -EINVAL,
          "RT-7 foreign ITensorHandle rejected safely without RTTI UB");
    xexe->SetInputs({});
    xexe->SetOutputs({});
  }
  CHECK(xh_in->MapFlags() == XRING_NPU_MAP_FLAG_ALL, "in handle map_flags == ALL (0x7)");
  CHECK((xh_in->IommuProt() & XRING_NPU_IOMMU_READ) != 0u, "in handle IOMMU_READ");
  CHECK((xh_out->IommuProt() & XRING_NPU_IOMMU_WRITE) != 0u, "out handle IOMMU_WRITE");
  if (pipe_in[0] < 16) {
    CHECK(xh_in->MappedFd() >= 16, "low DMA-BUF fd lifted to >= 16 (avoids OCM IDR collision)");
  }

  /* IOMMU_READ / IOMMU_WRITE direction enforcement in Verify() */
  xexe->SetInputs({h_out});
  xexe->SetOutputs({h_out});
  CHECK(!xexe->Verify() && xexe->LastError() == -EACCES,
        "Verify rejects write-only OUTPUT tensor bound as INPUT (-EACCES)");
  xexe->SetInputs({h_in});
  xexe->SetOutputs({h_in});
  CHECK(!xexe->Verify() && xexe->LastError() == -EACCES,
        "Verify rejects read-only INPUT tensor bound as OUTPUT (-EACCES)");
  xexe->SetInputs({});
  xexe->SetOutputs({});

  /* Bind distinct in/out and PROVE P0-5 GetOutputs() returns output_handles_ (NOT input_handles_)! */
  xexe->SetInput(h_in);
  xexe->SetOutput(h_out);
  auto got_in = exe_base->Getinputs();
  auto got_out = exe_base->GetOutputs();
  CHECK(got_in.size() == 1u && got_in[0] == h_in, "Getinputs() returns h_in");
  CHECK(got_out.size() == 1u && got_out[0] == h_out && got_out[0] != got_in[0],
        "P0-5 FIX: virtual IExecutable::GetOutputs() returns h_out (NOT h_in!)");

  CHECK(xexe->Verify(), "Executable Verify() passes");
  /* Non-DMA-BUF OS pipe fd MUST fail closed when triggered on strict mock backend (ALL-P0-17) */
  CHECK(!xexe->Trigger(false) && xexe->LastError() < 0,
        "ALL-P0-17: non-DMA-BUF raw pipe fd rejected Fail-Closed on Trigger()");

  /* Real zero-copy DMA-BUF import + Submit + Trigger executes linked NTD/VTD/PatchIO */
  {
    struct xring_npu_dmabuf real_in{-1, 0u, nullptr};
    struct xring_npu_dmabuf real_out{-1, 0u, nullptr};
    CHECK(xring_npu_dmabuf_alloc(xdev->RawSession(), 4096u, &real_in) == 0 &&
          xring_npu_dmabuf_alloc(xdev->RawSession(), 4096u, &real_out) == 0,
          "allocate real DMA-BUFs for zero-copy Trigger()");
    std::memset(real_in.cpu_ptr, 0x3A, 2048u);
    std::memset(real_out.cpu_ptr, 0x00, 2048u);
    DmaBufferDesc rdm_in{ real_in.fd };
    DmaBufferDesc rdm_out{ real_out.fd };
    auto rh_in = xexe->ImportDmaBufTensor(in_spec, rdm_in, 0u, 2048u, false);
    auto rh_out = xexe->ImportDmaBufTensor(out_spec, rdm_out, 0u, 2048u, false);
    CHECK(rh_in != nullptr && rh_out != nullptr, "ImportDmaBufTensor real DMA-BUFs succeed");
    CHECK(xring_npu_dmabuf_sync(xdev->RawSession(), real_in.fd,
                                XRING_NPU_DMA_BUF_SYNC_START | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0 &&
          xring_npu_dmabuf_sync(xdev->RawSession(), real_in.fd,
                                XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0,
          "caller pairs WRITE START/END on imported zero-copy input DMA-BUF");
    xexe->SetInputs({rh_in});
    xexe->SetOutputs({rh_out});
    CHECK(xexe->Verify(), "Real DMA-BUF Verify() passes");
    /* Submit with unknown ref rejected (-ENOENT); valid submit + trigger succeeds */
    CHECK(!xexe->Submit(exe_base, false) && xexec->LastError() == -ENOENT,
          "Submit rejects unknown reference executable (-ENOENT)");
    CHECK(xexe->Submit(nullptr, true) && xexec->Trigger(false), "Submit + Trigger succeeds");
    CHECK(xexe->LastJobInfo().state == XRING_NPU_JOB_COMPLETED &&
          xexe->LastJobInfo().stream_id >= 1u && xexe->LastJobInfo().task_id >= 1u,
          "job completed cleanly via real NTD/VTD/PatchIO");
    xexe->SetInputs({});
    xexe->SetOutputs({});
    rh_in.reset();
    rh_out.reset();
    CHECK(xring_npu_dmabuf_free(xdev->RawSession(), &real_in) == 0 &&
          xring_npu_dmabuf_free(xdev->RawSession(), &real_out) == 0,
          "free real zero-copy DMA-BUFs");
  }

  /* Non-executable metadata container MUST Fail-Closed with -ENOTSUP on Trigger() */
  {
    std::string sha_meta;
    auto bin_meta = MakeMetadataOnlyVpmn(1u, 1u, false, &sha_meta);
    auto exe_meta = std::static_pointer_cast<XringNnrtExecutable>(
        xexec->CreateExecutableWithSha256(bin_meta, sha_meta, 1u, 1u));
    CHECK(exe_meta != nullptr, "metadata-only container prepares for inspection");
    if (exe_meta) {
      auto mi = exe_meta->AllocateTensor(in_spec);
      auto mo = exe_meta->AllocateTensor(out_spec);
      exe_meta->SetInputs({mi});
      exe_meta->SetOutputs({mo});
      CHECK(!exe_meta->Trigger(false) && exe_meta->LastError() == -ENOTSUP,
            "ALL-P0-17: metadata-only NBG rejected -ENOTSUP on Trigger()");
    }
  }

  /* 5. R/W overlap rejection (-EADDRINUSE) when same DMA-BUF slice bound to input & output */
  {
    TensorSpec rw_spec(DataType::FLOAT16, {16u, 16u, 4u, 1u}, TensorAttribute::VARIABLE);
    auto h_rw = xexe->ImportDmaBufTensor(rw_spec, dm_in, 0u, 2048u, true);
    CHECK(h_rw != nullptr, "ImportDmaBufTensor VARIABLE handle succeeds with fd lift");
    if (h_rw) {
      xexe->SetInputs({h_rw});
      xexe->SetOutputs({h_rw});
      CHECK(!xexe->Trigger(false) && xexe->LastError() == -EADDRINUSE,
            "R/W overlap rejected with -EADDRINUSE");
    }
  }

  /* 6. R/R shared input allowed on 2-input model + AllocateTensor real DMA-BUF copy roundtrip */
  {
    std::string sha2;
    auto bin2 = MakeCleanVpmn(2u, 1u, false, &sha2);
    auto exe2 = std::static_pointer_cast<XringNnrtExecutable>(
        xexec->CreateExecutableWithSha256(bin2, sha2, 2u, 1u));
    CHECK(exe2 != nullptr, "2-input model prepared");
    if (exe2) {
      std::vector<uint8_t> in_bytes(2048u, 0x5Cu);
      std::vector<uint8_t> out_bytes(2048u, 0x00u);
      auto shared_in = exe2->AllocateTensor(in_spec, in_bytes.data(), 2048u);
      auto out2 = exe2->AllocateTensor(out_spec);
      CHECK(shared_in != nullptr && out2 != nullptr, "AllocateTensor real DMA-BUF succeeds");
      exe2->SetInputs({shared_in, shared_in});
      exe2->SetOutputs({out2});
      CHECK(exe2->Verify() && exe2->Trigger(false), "R/R shared input allowed & runs");
      CHECK(out2->CopyDataFromTensor(out_bytes.data()), "AllocateTensor CopyDataFromTensor succeeds");
      bool any_nonzero = false;
      for (uint8_t b : out_bytes) {
        if (b != 0u) { any_nonzero = true; break; }
      }
      CHECK(any_nonzero, "real DMA-BUF output populated by linked execution");
    }
  }

  /* 7. Teardown -> 100% idle power/wakelock release */
  h_in.reset();
  h_out.reset();
  xh_in.reset();
  xh_out.reset();
  got_in.clear();
  got_out.clear();
  xexe.reset();
  exe_base.reset();
  xexec.reset();
  exec_base.reset();

  xdev->WaitDeviceIdle();
  CHECK(xdev->DeviceExit(), "DeviceExit cleanly releases session");
  xdev.reset();
  devs.clear();
  platform_dispatch::SetSessionConfigForEnumerate(nullptr);

  close(pipe_in[0]); close(pipe_in[1]);
  close(pipe_out[0]); close(pipe_out[1]);

  CHECK(!mock.powered_on, "NPU powered off on idle/exit");
  CHECK(mock.voted_min_hz == 0u, "devfreq QoS min vote released to 0 Hz");
  CHECK(mock.open_fd_count == 0u, "zero open /dev/hpc-* mock fds remain");
  xring_npu_mock_dev_destroy(&mock);
}

static void* TsanAdapterThread(void* arg) {
  (void)arg;
  struct xring_npu_mock_dev mock;
  struct xring_npu_dev_ops ops;
  struct xring_npu_session_cfg cfg;

  if (xring_npu_mock_dev_init(&mock) != 0) return nullptr;
  xring_npu_mock_dev_ops(&mock, &ops);
  std::memset(&cfg, 0, sizeof(cfg));
  cfg.ops = &ops;

  std::string sha;
  auto bin = MakeCleanVpmn(1u, 1u, false, &sha);
  TensorSpec in_spec(DataType::FLOAT16, {16u, 16u, 4u, 1u}, TensorAttribute::INPUT);
  TensorSpec out_spec(DataType::FLOAT16, {16u, 16u, 4u, 1u}, TensorAttribute::OUTPUT);

  for (int iter = 0; iter < 8; ++iter) {
    auto dev = XringNnrtDevice::Open(&cfg);
    if (!dev) break;
    auto exec = std::static_pointer_cast<XringNnrtExecutor>(dev->CreateExecutor(0, 6, nullptr));
    auto exe = std::static_pointer_cast<XringNnrtExecutable>(
        exec->CreateExecutableWithSha256(bin, sha, 1u, 1u));
    auto hi = exe->AllocateTensor(in_spec);
    auto ho = exe->AllocateTensor(out_spec);
    exe->SetInput(hi);
    exe->SetOutput(ho);
    auto outs = exe->GetOutputs();
    if (outs.size() != 1u || outs[0] != ho) {
      std::fprintf(stderr, "TSAN GetOutputs mismatch!\n");
    }
    (void)exe->Trigger(false);
    exe.reset();
    exec.reset();
    dev->WaitDeviceIdle();
    (void)dev->DeviceExit();
  }
  xring_npu_mock_dev_destroy(&mock);
  return nullptr;
}

static void TestTsanStress() {
  pthread_t th[4];
  for (int i = 0; i < 4; ++i)
    CHECK(pthread_create(&th[i], nullptr, TsanAdapterThread, nullptr) == 0, "create tsan thread");
  for (int i = 0; i < 4; ++i)
    CHECK(pthread_join(th[i], nullptr) == 0, "join tsan thread");
}

struct FailDmaHeapCtx {
  struct xring_npu_mock_dev* mock;
  struct xring_npu_dev_ops base;
  bool fail_dma_heap;
};

static int FailDmaHeapOpen(void* raw, const char* path, int flags) {
  auto* ctx = static_cast<FailDmaHeapCtx*>(raw);
  if (ctx->fail_dma_heap && path && std::strstr(path, "dma_heap") != nullptr)
    return -ENOENT;
  return ctx->base.open_fn(ctx->mock, path, flags);
}
static int FailDmaHeapClose(void* raw, int fd) {
  auto* ctx = static_cast<FailDmaHeapCtx*>(raw);
  return ctx->base.close_fn(ctx->mock, fd);
}
static int FailDmaHeapIoctl(void* raw, int fd, uint32_t req, void* arg) {
  auto* ctx = static_cast<FailDmaHeapCtx*>(raw);
  return ctx->base.ioctl_fn(ctx->mock, fd, req, arg);
}
static int64_t FailDmaHeapRead(void* raw, int fd, void* buf, size_t len) {
  auto* ctx = static_cast<FailDmaHeapCtx*>(raw);
  return ctx->base.read_fn(ctx->mock, fd, buf, len);
}
static int64_t FailDmaHeapWrite(void* raw, int fd, const void* buf, size_t len) {
  auto* ctx = static_cast<FailDmaHeapCtx*>(raw);
  return ctx->base.write_fn(ctx->mock, fd, buf, len);
}
static uint64_t FailDmaHeapNowMs(void* raw) {
  auto* ctx = static_cast<FailDmaHeapCtx*>(raw);
  return ctx->base.now_ms_fn(ctx->mock);
}
static void FailDmaHeapSleepUs(void* raw, uint32_t us) {
  auto* ctx = static_cast<FailDmaHeapCtx*>(raw);
  ctx->base.sleep_us_fn(ctx->mock, us);
}
static void* FailDmaHeapMmap(void* raw, int fd, size_t len) {
  auto* ctx = static_cast<FailDmaHeapCtx*>(raw);
  return ctx->base.mmap_fn(ctx->mock, fd, len);
}
static int FailDmaHeapMunmap(void* raw, void* addr, size_t len) {
  auto* ctx = static_cast<FailDmaHeapCtx*>(raw);
  return ctx->base.munmap_fn(ctx->mock, addr, len);
}
static int FailDmaHeapBackingId(void* raw, int fd, uint64_t* d, uint64_t* i) {
  auto* ctx = static_cast<FailDmaHeapCtx*>(raw);
  return ctx->base.backing_id_fn(ctx->mock, fd, d, i);
}

static void* NullMmapFn(void*, int, size_t) {
  return nullptr;
}

static bool DummyAsyncCallback(const void*) {
  return true;
}

class StubNonPreparedExecutable : public IExecutable {
 public:
  void SetInput(const std::shared_ptr<ITensorHandle>&) override {}
  void SetOutput(const std::shared_ptr<ITensorHandle>&) override {}
  void SetInputs(const std::vector<std::shared_ptr<ITensorHandle>>&) override {}
  void SetOutputs(const std::vector<std::shared_ptr<ITensorHandle>>&) override {}
  bool Submit(const std::shared_ptr<IExecutable>&, bool) override { return false; }
  bool Trigger(bool) override {
    trigger_calls++;
    return true;
  }
  bool Verify() override { return true; }
  std::shared_ptr<ITensorHandle> AllocateTensor(const TensorSpec&, void*, uint32_t) override {
    return nullptr;
  }
  uint32_t trigger_calls = 0u;
};

struct AdapterInterceptCtx {
  struct xring_npu_mock_dev* mock = nullptr;
  struct xring_npu_dev_ops base{};
  bool force_zero_vip_da = false;
  struct FdStat {
    int32_t fd = -1;
    uint32_t w_start = 0u;
    uint32_t w_end = 0u;
    uint32_t r_start = 0u;
    uint32_t r_end = 0u;
  };
  std::vector<FdStat> stats;

  FdStat& StatFor(int32_t fd) {
    for (auto& s : stats) {
      if (s.fd == fd) return s;
    }
    stats.push_back(FdStat{fd, 0u, 0u, 0u, 0u});
    return stats.back();
  }
};

static int AiOpen(void* raw, const char* path, int flags) {
  auto* c = static_cast<AdapterInterceptCtx*>(raw);
  return c->base.open_fn(c->mock, path, flags);
}
static int AiClose(void* raw, int fd) {
  auto* c = static_cast<AdapterInterceptCtx*>(raw);
  return c->base.close_fn(c->mock, fd);
}
static int AiIoctl(void* raw, int fd, uint32_t req, void* arg) {
  auto* c = static_cast<AdapterInterceptCtx*>(raw);
  int rc = c->base.ioctl_fn(c->mock, fd, req, arg);
  if (rc == 0 && req == XRING_NPU_IOC_DMA_BUF_SYNC && arg) {
    const auto* sy = static_cast<const struct xring_npu_dma_buf_sync*>(arg);
    uint32_t fl = static_cast<uint32_t>(sy->flags);
    auto& st = c->StatFor(static_cast<int32_t>(fd));
    bool is_end = ((fl & XRING_NPU_DMA_BUF_SYNC_END) != 0u);
    if ((fl & XRING_NPU_DMA_BUF_SYNC_WRITE) != 0u) {
      if (is_end) st.w_end++; else st.w_start++;
    }
    if ((fl & XRING_NPU_DMA_BUF_SYNC_READ) != 0u) {
      if (is_end) st.r_end++; else st.r_start++;
    }
  } else if (rc == 0 && c->force_zero_vip_da && req == XRING_NPU_IOC_HDEV_DMA_BUFF_MAP && arg) {
    auto* mi = static_cast<struct xring_npu_hpc_rpmsg_mem_info*>(arg);
    mi->vip.da = 0u;
  }
  return rc;
}
static int64_t AiRead(void* raw, int fd, void* buf, size_t len) {
  auto* c = static_cast<AdapterInterceptCtx*>(raw);
  return c->base.read_fn(c->mock, fd, buf, len);
}
static int64_t AiWrite(void* raw, int fd, const void* buf, size_t len) {
  auto* c = static_cast<AdapterInterceptCtx*>(raw);
  return c->base.write_fn(c->mock, fd, buf, len);
}
static uint64_t AiNowMs(void* raw) {
  auto* c = static_cast<AdapterInterceptCtx*>(raw);
  return c->base.now_ms_fn(c->mock);
}
static void AiSleepUs(void* raw, uint32_t us) {
  auto* c = static_cast<AdapterInterceptCtx*>(raw);
  c->base.sleep_us_fn(c->mock, us);
}
static void* AiMmap(void* raw, int fd, size_t len) {
  auto* c = static_cast<AdapterInterceptCtx*>(raw);
  return c->base.mmap_fn(c->mock, fd, len);
}
static int AiMunmap(void* raw, void* addr, size_t len) {
  auto* c = static_cast<AdapterInterceptCtx*>(raw);
  return c->base.munmap_fn(c->mock, addr, len);
}
static int AiBackingId(void* raw, int fd, uint64_t* d, uint64_t* i) {
  auto* c = static_cast<AdapterInterceptCtx*>(raw);
  return c->base.backing_id_fn(c->mock, fd, d, i);
}

static void TestWave3b2NpuP1Regressions() {
  TensorSpec in_spec(DataType::FLOAT16, {16u, 16u, 4u, 1u}, TensorAttribute::INPUT);
  TensorSpec out_spec(DataType::FLOAT16, {16u, 16u, 4u, 1u}, TensorAttribute::OUTPUT);
  TensorSpec var_spec(DataType::FLOAT16, {16u, 16u, 4u, 1u}, TensorAttribute::VARIABLE);

  std::string sha11, sha12;
  auto bin11 = MakeCleanVpmn(1u, 1u, false, &sha11);
  auto bin12 = MakeCleanVpmn(1u, 2u, false, &sha12);

  /* 1. P1-20: Real POSIX session & failed DMA-BUF alloc MUST fail closed (zero synthetic fallback) */
  {
    struct xring_npu_session_cfg pcfg;
    std::memset(&pcfg, 0, sizeof(pcfg));
    pcfg.ops = nullptr;
    pcfg.dev_root = "/nonexistent_xring_posix_p1_20_dev";
    auto pdev = XringNnrtDevice::Open(&pcfg);
    CHECK(pdev != nullptr && !pdev->IsMockSession(), "P1-20: open real POSIX session");
    if (pdev) {
      auto pexec = std::static_pointer_cast<XringNnrtExecutor>(pdev->CreateExecutor(0, 6, nullptr));
      CHECK(pexec->CreateExecutableWithSha256(bin11, sha11, 1u, 1u) == nullptr &&
            pexec->LastError() == -ENOENT,
            "P1-20: real POSIX session without /dev/hpc-* fails closed (-ENOENT)");
      struct xring_npu_dmabuf posix_db{-1, 0u, nullptr};
      CHECK(xring_npu_dmabuf_alloc(pdev->RawSession(), 4096u, &posix_db) == -ENOENT &&
            posix_db.fd < 0 && posix_db.cpu_ptr == nullptr,
            "P1-20: real POSIX dmabuf_alloc fails closed without synthetic fallback");
      pexec.reset();
      CHECK(pdev->DeviceExit(), "P1-20: POSIX device clean exit");
    }

    /* When /dev/dma_heap/system fails, AllocateTensor MUST return nullptr (no synthetic fd/host vec) */
    struct xring_npu_mock_dev mock_ex;
    FailDmaHeapCtx fctx{};
    struct xring_npu_dev_ops ops_ex{};
    struct xring_npu_session_cfg cfg_ex;
    CHECK(xring_npu_mock_dev_init(&mock_ex) == 0, "P1-20 dma_heap-fail mock init");
    fctx.mock = &mock_ex;
    xring_npu_mock_dev_ops(&mock_ex, &fctx.base);
    fctx.fail_dma_heap = true;
    ops_ex.user_ctx = &fctx;
    ops_ex.open_fn = FailDmaHeapOpen;
    ops_ex.close_fn = FailDmaHeapClose;
    ops_ex.ioctl_fn = FailDmaHeapIoctl;
    ops_ex.read_fn = FailDmaHeapRead;
    ops_ex.write_fn = FailDmaHeapWrite;
    ops_ex.now_ms_fn = FailDmaHeapNowMs;
    ops_ex.sleep_us_fn = FailDmaHeapSleepUs;
    ops_ex.mmap_fn = FailDmaHeapMmap;
    ops_ex.munmap_fn = FailDmaHeapMunmap;
    ops_ex.backing_id_fn = FailDmaHeapBackingId;
    std::memset(&cfg_ex, 0, sizeof(cfg_ex));
    cfg_ex.ops = &ops_ex;
    auto edev = XringNnrtDevice::Open(&cfg_ex);
    CHECK(edev != nullptr && edev->IsMockSession(), "P1-20 dma_heap-fail mock device open");
    if (edev) {
      auto eexec = std::static_pointer_cast<XringNnrtExecutor>(edev->CreateExecutor(0, 6, nullptr));
      auto eexe = std::static_pointer_cast<XringNnrtExecutable>(
          eexec->CreateExecutableWithSha256(bin11, sha11, 1u, 1u));
      CHECK(eexe != nullptr, "P1-20 dma_heap-fail exe prepared");
      if (eexe) {
        std::vector<uint8_t> init_data(2048u, 0x42u);
        CHECK(eexe->AllocateTensor(in_spec, nullptr, 0u) == nullptr && eexe->LastError() == -ENOENT,
              "P1-20: AllocateTensor(no data) fails closed (-ENOENT) when DMA-BUF alloc fails");
        CHECK(eexe->AllocateTensor(in_spec, init_data.data(), 2048u) == nullptr &&
              eexe->LastError() == -ENOENT,
              "P1-20: AllocateTensor(with data) fails closed (-ENOENT) without host vector fallback");
      }
      eexe.reset();
      eexec.reset();
      CHECK(edev->DeviceExit(), "P1-20 dma_heap-fail mock exit");
    }
    CHECK(mock_ex.open_fd_count == 0u, "P1-20 dma_heap-fail mock zero leaked fds");
    xring_npu_mock_dev_destroy(&mock_ex);

    /* Even on mock ops, a NULL cpu_ptr from mmap_fn MUST fail closed (never silently skip data copy) */
    struct xring_npu_mock_dev mock_mm;
    struct xring_npu_dev_ops ops_mm;
    struct xring_npu_session_cfg cfg_mm;
    CHECK(xring_npu_mock_dev_init(&mock_mm) == 0, "P1-20 mmap mock init");
    xring_npu_mock_dev_ops(&mock_mm, &ops_mm);
    ops_mm.mmap_fn = NullMmapFn;
    std::memset(&cfg_mm, 0, sizeof(cfg_mm));
    cfg_mm.ops = &ops_mm;
    auto mdev = XringNnrtDevice::Open(&cfg_mm);
    CHECK(mdev != nullptr && mdev->IsMockSession(), "P1-20 mmap mock device open");
    if (mdev) {
      auto mexec = std::static_pointer_cast<XringNnrtExecutor>(mdev->CreateExecutor(0, 6, nullptr));
      auto mexe = std::static_pointer_cast<XringNnrtExecutable>(
          mexec->CreateExecutableWithSha256(bin11, sha11, 1u, 1u));
      std::vector<uint8_t> init_data(2048u, 0x77u);
      CHECK(mexe != nullptr, "P1-20 mmap mock exe prepared");
      if (mexe) {
        CHECK(mexe->AllocateTensor(in_spec, init_data.data(), 2048u) == nullptr &&
              mexe->LastError() < 0,
              "P1-20: NULL mmap cpu_ptr fails closed instead of silently skipping data copy");
      }
      mexe.reset();
      mexec.reset();
      CHECK(mdev->DeviceExit(), "P1-20 mmap mock exit");
    }
    CHECK(mock_mm.open_fd_count == 0u, "P1-20 mmap mock zero leaked fds");
    xring_npu_mock_dev_destroy(&mock_mm);
  }

  /* 2. P1-21: Cross-session / cross-device handle & executable isolation (-EXDEV) */
  {
    struct xring_npu_mock_dev mock_a, mock_b;
    struct xring_npu_dev_ops ops_a, ops_b;
    struct xring_npu_session_cfg cfg_a, cfg_b;
    CHECK(xring_npu_mock_dev_init(&mock_a) == 0 && xring_npu_mock_dev_init(&mock_b) == 0,
          "P1-21 init two mock devs");
    xring_npu_mock_dev_ops(&mock_a, &ops_a);
    xring_npu_mock_dev_ops(&mock_b, &ops_b);
    std::memset(&cfg_a, 0, sizeof(cfg_a));
    std::memset(&cfg_b, 0, sizeof(cfg_b));
    cfg_a.ops = &ops_a;
    cfg_b.ops = &ops_b;

    auto dev_a = XringNnrtDevice::Open(&cfg_a);
    auto dev_b = XringNnrtDevice::Open(&cfg_b);
    CHECK(dev_a != nullptr && dev_b != nullptr, "P1-21 open dev_a and dev_b");
    CHECK(dev_a->SessionId() != 0u && dev_b->SessionId() != 0u &&
          dev_a->SessionId() != dev_b->SessionId(),
          "P1-21 distinct session IDs");

    auto exec_a = std::static_pointer_cast<XringNnrtExecutor>(dev_a->CreateExecutor(0, 6, nullptr));
    auto exec_b = std::static_pointer_cast<XringNnrtExecutor>(dev_b->CreateExecutor(0, 6, nullptr));
    auto exe_a = std::static_pointer_cast<XringNnrtExecutable>(
        exec_a->CreateExecutableWithSha256(bin11, sha11, 1u, 1u));
    auto exe_b = std::static_pointer_cast<XringNnrtExecutable>(
        exec_b->CreateExecutableWithSha256(bin11, sha11, 1u, 1u));
    auto hi_a = exe_a->AllocateTensor(in_spec);
    auto ho_a = exe_a->AllocateTensor(out_spec);
    auto hi_b = exe_b->AllocateTensor(in_spec);
    auto ho_b = exe_b->AllocateTensor(out_spec);
    CHECK(hi_a && ho_a && hi_b && ho_b, "P1-21 allocate tensors on both devices");

    /* Cross-device input & output bindings MUST fail Verify() and Trigger() with -EXDEV */
    exe_a->SetInputs({hi_b});
    exe_a->SetOutputs({ho_a});
    CHECK(!exe_a->Verify() && exe_a->LastError() == -EXDEV,
          "P1-21: cross-device input handle rejected -EXDEV");
    CHECK(!exe_a->Trigger(false) && exe_a->LastError() == -EXDEV,
          "P1-21: cross-device input Trigger rejected -EXDEV");

    exe_a->SetInputs({hi_a});
    exe_a->SetOutputs({ho_b});
    CHECK(!exe_a->Verify() && exe_a->LastError() == -EXDEV,
          "P1-21: cross-device output handle rejected -EXDEV");

    /* Cross-device executable Submit MUST fail -EXDEV */
    CHECK(!exec_a->Submit(exe_b, nullptr, true) && exec_a->LastError() == -EXDEV,
          "P1-21: cross-device Submit rejected -EXDEV");

    /* Same-device bindings succeed cleanly */
    exe_a->SetInputs({hi_a});
    exe_a->SetOutputs({ho_a});
    CHECK(exe_a->Verify() && exe_a->Trigger(false), "P1-21: same-device Trigger succeeds");

    hi_a.reset(); ho_a.reset(); hi_b.reset(); ho_b.reset();
    exe_a.reset(); exe_b.reset(); exec_a.reset(); exec_b.reset();
    CHECK(dev_a->DeviceExit() && dev_b->DeviceExit(), "P1-21 clean exit");
    CHECK(mock_a.open_fd_count == 0u && mock_b.open_fd_count == 0u, "P1-21 zero fd leak");
    xring_npu_mock_dev_destroy(&mock_a);
    xring_npu_mock_dev_destroy(&mock_b);
  }

  /* 3. P1-22: Strong task references & explicit rejection of unsupported async/callback params */
  {
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops ops;
    struct xring_npu_session_cfg cfg;
    CHECK(xring_npu_mock_dev_init(&mock) == 0, "P1-22 mock init");
    xring_npu_mock_dev_ops(&mock, &ops);
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.ops = &ops;

    auto dev = XringNnrtDevice::Open(&cfg);
    auto exec = std::static_pointer_cast<XringNnrtExecutor>(dev->CreateExecutor(0, 6, nullptr));
    auto exe = std::static_pointer_cast<XringNnrtExecutable>(
        exec->CreateExecutableWithSha256(bin11, sha11, 1u, 1u));
    auto hi = exe->AllocateTensor(in_spec);
    auto ho = exe->AllocateTensor(out_spec);
    exe->SetInputs({hi});
    exe->SetOutputs({ho});
    hi.reset();
    ho.reset();

    /* Unsupported async / callback parameters MUST be explicitly rejected with -ENOTSUP */
    CHECK(!exe->Trigger(true) && exe->LastError() == -ENOTSUP,
          "P1-22: XringNnrtExecutable::Trigger(true) rejected -ENOTSUP");
    CHECK(!dev->Trigger(true, nullptr) && dev->LastError() == -ENOTSUP,
          "P1-22: XringNnrtDevice::Trigger(true, null) rejected -ENOTSUP");
    CHECK(!dev->Trigger(false, DummyAsyncCallback) && dev->LastError() == -ENOTSUP,
          "P1-22: XringNnrtDevice::Trigger(false, cb) rejected -ENOTSUP");

    /* Submit exe and drop caller's strong ref: executor MUST keep strong ref alive and run it! */
    std::weak_ptr<IExecutable> obs(exe);
    CHECK(exec->Submit(exe, nullptr, true), "P1-22: Submit ephemeral exe succeeds");
    exe.reset();
    CHECK(!obs.expired() && exec->PendingTaskCount() == 1u,
          "P1-22: executor holds strong ref after caller drops shared_ptr");

    /* XringNnrtExecutor::Trigger(true) rejects -ENOTSUP WITHOUT discarding queued tasks */
    CHECK(!exec->Trigger(true) && exec->LastError() == -ENOTSUP,
          "P1-22: XringNnrtExecutor::Trigger(true) rejected -ENOTSUP");
    CHECK(!obs.expired() && exec->PendingTaskCount() == 1u,
          "P1-22: queued task preserved after Trigger(true) rejection");

    uint64_t launches_before = mock.launch_task_count;
    CHECK(exec->Trigger(false), "P1-22: Trigger(false) executes strong-ref queued task");
    CHECK(mock.launch_task_count == launches_before + 1u,
          "P1-22: queued task actually executed on NPU backend (not silently skipped)");
    CHECK(obs.expired() && exec->PendingTaskCount() == 0u,
          "P1-22: strong ref released cleanly after Trigger(false)");

    /* (a) Stale queued task whose underlying bound buffer was unmapped MUST fail -ENOENT (never silent success) */
    auto exe_stale = std::static_pointer_cast<XringNnrtExecutable>(
        exec->CreateExecutableWithSha256(bin11, sha11, 1u, 1u));
    auto hs_i = exe_stale->AllocateTensor(in_spec);
    auto hs_o = exe_stale->AllocateTensor(out_spec);
    auto xhs_i = std::static_pointer_cast<XringNnrtDmaBufTensorHandle>(hs_i);
    exe_stale->SetInputs({hs_i});
    exe_stale->SetOutputs({hs_o});
    CHECK(exec->Submit(exe_stale, nullptr, true), "P1-22: submit queued executable before invalidation");
    CHECK(xring_npu_buf_unmap(dev->RawSession(), xhs_i->BufHandle()) == 0,
          "P1-22: unmap underlying buffer to invalidate queued executable");
    xhs_i.reset();
    hs_i.reset();
    hs_o.reset();
    exe_stale.reset();
    CHECK(!exec->Trigger(false) && exec->LastError() == -ENOENT,
          "P1-22: invalidated queued executable explicitly fails -ENOENT (never silently skipped)");

    /* (b) Queued task after DeviceExit MUST explicitly fail -ENODEV without invoking task */
    auto stub_task = std::make_shared<StubNonPreparedExecutable>();
    CHECK(exec->Submit(stub_task, nullptr, true), "P1-22: submit non-prepared task before DeviceExit");
    CHECK(dev->DeviceExit(), "P1-22: clean DeviceExit while no prepared models exist");
    CHECK(!exec->Trigger(false) && exec->LastError() == -ENODEV && stub_task->trigger_calls == 0u,
          "P1-22: queued task after DeviceExit explicitly fails -ENODEV (never silent success)");
    stub_task.reset();
    exec.reset();
    CHECK(mock.open_fd_count == 0u, "P1-22 zero leaked fds");
    xring_npu_mock_dev_destroy(&mock);
  }

  /* 4. P1-23: Cross-fd dup() real backing alias detection in adapter Verify() & Trigger() */
  {
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops ops;
    struct xring_npu_session_cfg cfg;
    CHECK(xring_npu_mock_dev_init(&mock) == 0, "P1-23 mock init");
    xring_npu_mock_dev_ops(&mock, &ops);
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.ops = &ops;

    auto dev = XringNnrtDevice::Open(&cfg);
    auto exec = std::static_pointer_cast<XringNnrtExecutor>(dev->CreateExecutor(0, 6, nullptr));
    auto exe11 = std::static_pointer_cast<XringNnrtExecutable>(
        exec->CreateExecutableWithSha256(bin11, sha11, 1u, 1u));
    auto exe12 = std::static_pointer_cast<XringNnrtExecutable>(
        exec->CreateExecutableWithSha256(bin12, sha12, 1u, 2u));

    /* (a) Real OS pipe() + dup() imported as INPUT and OUTPUT -> different fds/IOVAs, same inode */
    int pfd[2] = { -1, -1 };
    CHECK(pipe(pfd) == 0, "P1-23 create OS pipe");
    int dup_fd = dup(pfd[0]);
    CHECK(dup_fd >= 0 && dup_fd != pfd[0], "P1-23 dup OS fd");

    DmaBufferDesc dm_a{ pfd[0] };
    DmaBufferDesc dm_b{ dup_fd };
    auto ha = exe11->ImportDmaBufTensor(in_spec, dm_a, 0u, 2048u, true);
    auto hb = exe11->ImportDmaBufTensor(out_spec, dm_b, 0u, 2048u, true);
    auto hb_disj = exe11->ImportDmaBufTensor(out_spec, dm_b, 2048u, 2048u, true);
    auto ha_out = exe12->ImportDmaBufTensor(out_spec, dm_a, 0u, 2048u, true);
    auto h_sep = exe12->AllocateTensor(in_spec);
    CHECK(ha && hb && hb_disj && ha_out && h_sep, "P1-23 import dup OS fds");

    auto xha = std::static_pointer_cast<XringNnrtDmaBufTensorHandle>(ha);
    auto xhb = std::static_pointer_cast<XringNnrtDmaBufTensorHandle>(hb);
    CHECK(xha->MappedFd() != xhb->MappedFd() && xha->BufHandle() != xhb->BufHandle(),
          "P1-23 dup fds map to distinct fds and handles");
    CHECK(xha->HasBackingId() && xhb->HasBackingId() &&
          xha->BackingDev() == xhb->BackingDev() && xha->BackingIno() == xhb->BackingIno(),
          "P1-23 dup OS fds share exact (st_dev, st_ino)");

    /* R/W overlapping on dup OS fds -> -EADDRINUSE in Verify() and Trigger() */
    exe11->SetInputs({ha});
    exe11->SetOutputs({hb});
    CHECK(!exe11->Verify() && exe11->LastError() == -EADDRINUSE,
          "P1-23: cross-fd dup() R/W overlap rejected -EADDRINUSE in Verify()");
    CHECK(!exe11->Trigger(false) && exe11->LastError() == -EADDRINUSE,
          "P1-23: cross-fd dup() R/W overlap rejected -EADDRINUSE in Trigger()");

    /* W/W overlapping on dup OS fds -> -EADDRINUSE */
    exe12->SetInputs({h_sep});
    exe12->SetOutputs({ha_out, hb});
    CHECK(!exe12->Verify() && exe12->LastError() == -EADDRINUSE,
          "P1-23: cross-fd dup() W/W overlap rejected -EADDRINUSE in Verify()");

    /* Disjoint slices [0, 2048) and [2048, 2048) on dup OS fds -> Verify() passes */
    exe11->SetInputs({ha});
    exe11->SetOutputs({hb_disj});
    CHECK(exe11->Verify(), "P1-23: disjoint slices on dup OS fds pass Verify()");

    /* (b) Mock DMA-BUF dup -> real runtime + adapter cross-fd alias check & disjoint execution */
    struct xring_npu_dmabuf db_m{-1, 0u, nullptr};
    int32_t mock_dup = -1;
    CHECK(xring_npu_dmabuf_alloc(dev->RawSession(), 4096u, &db_m) == 0, "P1-23 alloc mock dmabuf");
    CHECK(xring_npu_mock_dev_dup_dmabuf(&mock, db_m.fd, &mock_dup) == 0, "P1-23 dup mock dmabuf");
    DmaBufferDesc mdm_a{ db_m.fd };
    DmaBufferDesc mdm_b{ mock_dup };
    auto mha = exe11->ImportDmaBufTensor(in_spec, mdm_a, 0u, 2048u, false);
    auto mhb_ov = exe11->ImportDmaBufTensor(out_spec, mdm_b, 0u, 2048u, false);
    CHECK(mha && mhb_ov, "P1-23 import mock dup dmabufs");
    CHECK(xring_npu_dmabuf_sync(dev->RawSession(), db_m.fd,
                                XRING_NPU_DMA_BUF_SYNC_START | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0 &&
          xring_npu_dmabuf_sync(dev->RawSession(), db_m.fd,
                                XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_WRITE) == 0,
          "P1-23 caller pairs WRITE START/END on imported mock input DMA-BUF");
    exe11->SetInputs({mha});
    exe11->SetOutputs({mhb_ov});
    CHECK(!exe11->Verify() && exe11->LastError() == -EADDRINUSE,
          "P1-23: mock dup DMA-BUF R/W overlap rejected -EADDRINUSE");
    /* Unmap mhb_ov before re-importing same mock_dup fd with disjoint offset (avoids -EEXIST) */
    exe11->SetOutputs({});
    mhb_ov.reset();
    auto mhb_ok = exe11->ImportDmaBufTensor(out_spec, mdm_b, 2048u, 2048u, false);
    CHECK(mhb_ok != nullptr, "P1-23 import mock dup dmabuf disjoint slice");
    exe11->SetOutputs({mhb_ok});
    CHECK(exe11->Verify() && exe11->Trigger(false),
          "P1-23: mock dup DMA-BUF disjoint slices execute cleanly");

    exe11->SetInputs({}); exe11->SetOutputs({});
    exe12->SetInputs({}); exe12->SetOutputs({});
    ha.reset(); hb.reset(); hb_disj.reset(); ha_out.reset(); h_sep.reset();
    xha.reset(); xhb.reset();
    mha.reset(); mhb_ov.reset(); mhb_ok.reset();
    CHECK(ops.close_fn(&mock, mock_dup) == 0, "P1-23 close mock dup fd");
    CHECK(xring_npu_dmabuf_free(dev->RawSession(), &db_m) == 0, "P1-23 free mock dmabuf");
    close(dup_fd);
    close(pfd[0]);
    close(pfd[1]);
    exe11.reset(); exe12.reset(); exec.reset();
    CHECK(dev->DeviceExit(), "P1-23 clean DeviceExit");
    CHECK(mock.open_fd_count == 0u, "P1-23 zero leaked fds");
    xring_npu_mock_dev_destroy(&mock);
  }

  /* 5. P1-16 adapter RAII: unmap failure quarantines owned DMA-BUF & dup fd until DeviceExit */
  {
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops ops;
    struct xring_npu_session_cfg cfg;
    CHECK(xring_npu_mock_dev_init(&mock) == 0, "P1-16 RAII mock init");
    xring_npu_mock_dev_ops(&mock, &ops);
    std::memset(&cfg, 0, sizeof(cfg));
    cfg.ops = &ops;

    int pfd[2] = { -1, -1 };
    CHECK(pipe(pfd) == 0, "P1-16 RAII pipe");
    DmaBufferDesc dm_p{ pfd[0] };

    auto dev = XringNnrtDevice::Open(&cfg);
    auto exec = std::static_pointer_cast<XringNnrtExecutor>(dev->CreateExecutor(0, 6, nullptr));
    auto exe = std::static_pointer_cast<XringNnrtExecutable>(
        exec->CreateExecutableWithSha256(bin11, sha11, 1u, 1u));
    auto h_alloc = exe->AllocateTensor(in_spec);
    auto h_imp = exe->ImportDmaBufTensor(var_spec, dm_p, 0u, 2048u, true);
    CHECK(h_alloc && h_imp, "P1-16 RAII allocate & import tensors");

    mock.inject_unmap_fail = true;
    h_alloc.reset();
    h_imp.reset();

    bool tainted = false;
    int32_t terr = 0;
    uint32_t qcnt = 0u;
    CHECK(xring_npu_session_get_taint(dev->RawSession(), &tainted, &terr, &qcnt) == 0 &&
          tainted && terr == -EIO && qcnt == 2u,
          "P1-16 RAII: both failed unmaps quarantined safely without premature free/close");

    exe.reset();
    exec.reset();
    CHECK(dev->DeviceExit(), "P1-16 RAII: DeviceExit destroys session & frees quarantined backings");
    close(pfd[0]);
    close(pfd[1]);
    CHECK(mock.open_fd_count == 0u && !mock.powered_on, "P1-16 RAII zero leaked mock fds");
    xring_npu_mock_dev_destroy(&mock);
  }

  /* 6. B1 + B2 + B3 adapter regressions: per-fd sync pairing, READ END error, MAP-fail quarantine adoption */
  {
    struct xring_npu_mock_dev mock;
    AdapterInterceptCtx actx;
    struct xring_npu_dev_ops ops{};
    struct xring_npu_session_cfg cfg{};
    CHECK(xring_npu_mock_dev_init(&mock) == 0, "B1..B3 adapter mock init");
    actx.mock = &mock;
    xring_npu_mock_dev_ops(&mock, &actx.base);
    ops.user_ctx = &actx;
    ops.open_fn = AiOpen;
    ops.close_fn = AiClose;
    ops.ioctl_fn = AiIoctl;
    ops.read_fn = AiRead;
    ops.write_fn = AiWrite;
    ops.now_ms_fn = AiNowMs;
    ops.sleep_us_fn = AiSleepUs;
    ops.mmap_fn = AiMmap;
    ops.munmap_fn = AiMunmap;
    ops.backing_id_fn = AiBackingId;
    cfg.ops = &ops;

    auto dev = XringNnrtDevice::Open(&cfg);
    auto exec = std::static_pointer_cast<XringNnrtExecutor>(dev->CreateExecutor(0, 6, nullptr));
    auto exe12 = std::static_pointer_cast<XringNnrtExecutable>(
        exec->CreateExecutableWithSha256(bin12, sha12, 1u, 2u));
    CHECK(dev && exec && exe12, "B1..B3 adapter init exe12");

    /* B1: AllocateTensor + CopyDataToTensor + Trigger + CopyDataFromTensor exact per-fd START==END */
    std::vector<uint8_t> in_bytes(2048u, 0x6Bu);
    std::vector<uint8_t> out0_bytes(2048u, 0u);
    std::vector<uint8_t> out1_bytes(2048u, 0u);
    actx.stats.clear();
    auto hi = exe12->AllocateTensor(in_spec, in_bytes.data(), 2048u);
    auto ho0 = exe12->AllocateTensor(out_spec);
    auto ho1 = exe12->AllocateTensor(out_spec);
    CHECK(hi && ho0 && ho1, "B1 adapter allocate 1-in 2-out");
    CHECK(hi->CopyDataToTensor(in_bytes.data(), 2048u), "B1 adapter CopyDataToTensor");
    exe12->SetInputs({hi});
    exe12->SetOutputs({ho0, ho1});
    CHECK(exe12->Verify() && exe12->Trigger(false), "B1 adapter Trigger(false) succeeds");
    CHECK(ho0->CopyDataFromTensor(out0_bytes.data()) && ho1->CopyDataFromTensor(out1_bytes.data()),
          "B1 adapter CopyDataFromTensor succeeds");
    CHECK(!actx.stats.empty(), "B1 adapter observed DMA-BUF syncs");
    for (const auto& s : actx.stats) {
      CHECK(s.w_start == s.w_end, "B1 adapter per-fd write_start == write_end");
      CHECK(s.r_start == s.r_end, "B1 adapter per-fd read_start == read_end");
    }

    /* B2: Output READ END failure during Trigger() -> Trigger returns false, jobs_completed unchanged */
    struct xring_npu_device_info d_before{}, d_after{};
    CHECK(dev->ProbeDeviceInfo(&d_before), "B2 probe before");
    mock.inject_sync_fail_flags = XRING_NPU_DMA_BUF_SYNC_END | XRING_NPU_DMA_BUF_SYNC_READ;
    mock.inject_sync_fail_fd = 0;
    mock.inject_sync_fail_countdown = 1u; /* fail 2nd output READ END */
    CHECK(!exe12->Trigger(false) && exe12->LastError() == -EIO,
          "B2 adapter: 2nd output READ END failure fails Trigger(-EIO)");
    CHECK(dev->ProbeDeviceInfo(&d_after) && d_after.jobs_completed == d_before.jobs_completed,
          "B2 adapter: jobs_completed NOT incremented on output READ END failure");
    mock.inject_sync_fail_flags = 0u;
    mock.inject_sync_fail_countdown = 0u;

    exe12->SetInputs({});
    exe12->SetOutputs({});
    hi.reset();
    ho0.reset();
    ho1.reset();

    /* B3: AllocateTensor & ImportDmaBufTensor hit MAP vip.da==0 + rollback UNMAP failure ->
     * quarantined slot adopts owned_db & owned_dup (NOT prematurely closed) until DeviceExit! */
    int pfd[2] = { -1, -1 };
    CHECK(pipe(pfd) == 0, "B3 adapter pipe");
    int fd_before_imp = CountOpenFds();
    actx.force_zero_vip_da = true;
    mock.inject_unmap_fail = true;

    CHECK(exe12->AllocateTensor(in_spec) == nullptr && exe12->LastError() == -EBADMSG,
          "B3 adapter AllocateTensor fails -EBADMSG and quarantines owned_db");
    bool tainted = false;
    int32_t terr = 0;
    uint32_t qcnt = 0u;
    CHECK(xring_npu_session_get_taint(dev->RawSession(), &tainted, &terr, &qcnt) == 0 &&
          tainted && terr == -EIO && qcnt == 1u,
          "B3 adapter AllocateTensor registered quarantined slot & adopted backing");

    /* Create fresh clean session to test ImportDmaBufTensor low-fd dup adoption on MAP-fail */
    exe12.reset();
    exec.reset();
    CHECK(dev->DeviceExit(), "B3 adapter first DeviceExit releases quarantined AllocateTensor backing");
    CHECK(mock.open_fd_count == 0u, "B3 adapter first mock zero fd leak");

    auto dev2 = XringNnrtDevice::Open(&cfg);
    auto exec2 = std::static_pointer_cast<XringNnrtExecutor>(dev2->CreateExecutor(0, 6, nullptr));
    auto exe2 = std::static_pointer_cast<XringNnrtExecutable>(
        exec2->CreateExecutableWithSha256(bin11, sha11, 1u, 1u));
    DmaBufferDesc dm_low{ pfd[0] };
    CHECK(exe2->ImportDmaBufTensor(in_spec, dm_low, 0u, 2048u, true) == nullptr &&
          exe2->LastError() == -EBADMSG,
          "B3 adapter ImportDmaBufTensor fails -EBADMSG and adopts lifted dup fd");
    CHECK(CountOpenFds() == fd_before_imp + 1,
          "B3 adapter lifted dup fd retained by quarantine slot (NOT prematurely closed!)");
    CHECK(xring_npu_session_get_taint(dev2->RawSession(), &tainted, &terr, &qcnt) == 0 &&
          tainted && terr == -EIO && qcnt == 1u,
          "B3 adapter ImportDmaBufTensor registered quarantined slot");

    exe2.reset();
    exec2.reset();
    CHECK(dev2->DeviceExit(), "B3 adapter second DeviceExit closes rpmsg_fd then adopted dup fd");
    CHECK(CountOpenFds() == fd_before_imp,
          "B3 adapter adopted dup fd released cleanly on DeviceExit (zero fd leak)");
    close(pfd[0]);
    close(pfd[1]);
    CHECK(mock.open_fd_count == 0u && !mock.powered_on, "B3 adapter mock zero fd leak");
    xring_npu_mock_dev_destroy(&mock);
  }
}

int main() {
  int fd_before = CountOpenFds();
  TestCoreAdapterAndBugs();
  TestWave3b2NpuP1Regressions();
  TestTsanStress();
  int fd_after = CountOpenFds();

  CHECK(fd_before >= 0 && fd_after == fd_before, "fd_delta == 0");

  if (g_fails == 0u) {
    std::printf("U3B_TIMVX_ADAPTER_SUITE_PASS checks=%u fd_before=%d fd_after=%d fd_delta=%d\n",
                g_checks, fd_before, fd_after, fd_after - fd_before);
    return 0;
  }
  std::fprintf(stderr, "U3B_TIMVX_ADAPTER_SUITE_FAIL fails=%u/%u fd_delta=%d\n",
               g_fails, g_checks, fd_after - fd_before);
  return 1;
}
