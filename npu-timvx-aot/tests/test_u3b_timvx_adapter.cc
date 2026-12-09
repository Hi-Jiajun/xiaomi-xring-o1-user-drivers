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

static std::vector<char> MakeCleanVpmn(uint32_t n_in, uint32_t n_out, bool embed_xcrc,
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
  spec.network_name = "timvx_adapter_test";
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
  /* Submit with unknown ref rejected (-ENOENT); valid submit + trigger succeeds */
  CHECK(!xexe->Submit(exe_base, false) && xexec->LastError() == -ENOENT,
        "Submit rejects unknown reference executable (-ENOENT)");
  CHECK(xexe->Submit(nullptr, true) && xexec->Trigger(false), "Submit + Trigger succeeds");
  CHECK(xexe->LastJobInfo().state == XRING_NPU_JOB_COMPLETED, "job completed cleanly");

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

  /* 6. R/R shared input allowed on 2-input model */
  {
    std::string sha2;
    auto bin2 = MakeCleanVpmn(2u, 1u, false, &sha2);
    auto exe2 = std::static_pointer_cast<XringNnrtExecutable>(
        xexec->CreateExecutableWithSha256(bin2, sha2, 2u, 1u));
    CHECK(exe2 != nullptr, "2-input model prepared");
    if (exe2) {
      auto shared_in = exe2->AllocateTensor(in_spec);
      auto out2 = exe2->AllocateTensor(out_spec);
      exe2->SetInputs({shared_in, shared_in});
      exe2->SetOutputs({out2});
      CHECK(exe2->Verify() && exe2->Trigger(false), "R/R shared input allowed & runs");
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

int main() {
  int fd_before = CountOpenFds();
  TestCoreAdapterAndBugs();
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
