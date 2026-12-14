/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * tim_vx_xring_nnrt_adapter.h - Independent zero-OpenVX (zero VX/vx.h) C++14
 * TIM-VX platform::IDevice / IExecutor / IExecutable / ITensorHandle adapter
 * backed exclusively by open-source libxring_npu_nnrt (OHOS musl compatible).
 *
 * Implements Errata P0-4, P0-5, and P0-6:
 *  1) Zero VX/vx.h or ovxlib dependency; platform_dispatch decoupled from native.cc.
 *  2) Explicitly overrides IExecutable::GetOutputs() returning output_handles_
 *     (fixing upstream VeriSilicon/TIM-VX@702715d714 platform.h:122 bug that
 *     mistakenly returned input_handles_).
 *  3) Adds XringNnrtExecutable::ImportDmaBufTensor(spec, DmaBufferDesc, off, sz)
 *     for zero-copy DMA-BUF tensor binding with fd>=16 lifting & guard_4k=true.
 *  4) Validates pre-compiled VPMN binaries via external SHA-256 sidecar digest
 *     without ever modifying +0x148/+0x14C ("XCRC").
 */
#ifndef TIM_VX_XRING_NNRT_ADAPTER_H_
#define TIM_VX_XRING_NNRT_ADAPTER_H_

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "xring_npu.h"

#ifndef TIM_VX_XRING_API
#if defined(__GNUC__) || defined(__clang__)
#define TIM_VX_XRING_API __attribute__((visibility("default")))
#else
#define TIM_VX_XRING_API
#endif
#endif

namespace tim {
namespace vx {

/* Independent subset of VeriSilicon/TIM-VX@702715d714 tensor/types headers (zero VX/vx.h). */
enum class DataType : uint32_t {
  UNKNOWN = 0,
  INT8,
  UINT8,
  INT16,
  UINT16,
  INT32,
  UINT32,
  FLOAT16,
  FLOAT32,
  BOOL8,
  BFLOAT16,
  INT4,
  UINT4,
  INT64,
  UINT64,
  FLOAT64,
};

enum class QuantType : uint32_t {
  NONE = 0,
  DYNAMIC_FIXED_POINT,
  ASYMMETRIC,
  SYMMETRIC_PER_CHANNEL,
};

enum class TensorAttribute : uint32_t {
  CONSTANT = 1u << 0,
  TRANSIENT = 1u << 1,
  VARIABLE = 1u << 2,
  INPUT = 1u << 3,
  OUTPUT = 1u << 4,
};

using ShapeType = std::vector<uint32_t>;

/* Upstream TIM-VX@702715d714 include/tim/vx/tensor.h:139 DmaBufferDesc ABI. */
struct DmaBufferDesc {
  int64_t fd = -1;
};

struct Quantization {
  QuantType type = QuantType::NONE;
  int32_t zero_point = 0;
  float scale = 1.0f;
  int8_t fl = 0;
};

struct TensorSpec {
  DataType datatype_ = DataType::UNKNOWN;
  ShapeType shape_;
  TensorAttribute attr_ = TensorAttribute::INPUT;
  Quantization quant_;

  TensorSpec() = default;
  TensorSpec(DataType dt, const ShapeType& shape, TensorAttribute attr,
             const Quantization& quant = Quantization())
      : datatype_(dt), shape_(shape), attr_(attr), quant_(quant) {}

  int64_t GetByteSize() const;
  int64_t GetElementNum() const;
};

/* Forward declarations for OpenVX-free runtime subset. */
class Context;
class Graph;
class Tensor;

namespace platform {

class IDevice;
class IExecutable;
class IExecutor;
class ITensorHandle;

/*
 * Upstream TIM-VX@702715d714 include/tim/vx/platform/platform.h base interfaces.
 * Note: IExecutable::GetOutputs() intentionally reproduces the exact upstream
 * virtual signature (where upstream platform.h:122 returned input_handles_),
 * so XringNnrtExecutable::GetOutputs() explicitly overrides and fixes it.
 */
class ITensorHandle {
 public:
  virtual ~ITensorHandle() = default;
  virtual bool CopyDataToTensor(const void* data, uint32_t size_in_bytes) = 0;
  virtual bool CopyDataFromTensor(void* data) = 0;
  virtual std::shared_ptr<Tensor> GetTensor() const { return tensor_; }
  virtual TensorSpec& GetSpec() { return spec_; }
  virtual bool IsXringNnrtHandle() const { return false; }

 protected:
  std::shared_ptr<Tensor> tensor_;
  TensorSpec spec_;
};

class IExecutable : public std::enable_shared_from_this<IExecutable> {
 public:
  virtual ~IExecutable() = default;
  virtual void SetInput(const std::shared_ptr<ITensorHandle>& th) = 0;
  virtual void SetOutput(const std::shared_ptr<ITensorHandle>& th) = 0;
  virtual void SetInputs(const std::vector<std::shared_ptr<ITensorHandle>>& ths) = 0;
  virtual void SetOutputs(const std::vector<std::shared_ptr<ITensorHandle>>& ths) = 0;
  /* Reproduces upstream platform.h:122 bug on base class; overridden in XringNnrtExecutable. */
  virtual std::vector<std::shared_ptr<ITensorHandle>> GetOutputs() { return input_handles_; }
  virtual std::vector<std::shared_ptr<ITensorHandle>> Getinputs() { return input_handles_; }
  virtual bool Submit(const std::shared_ptr<IExecutable>& ref, bool after = true) = 0;
  virtual bool Trigger(bool async = false) = 0;
  virtual bool Verify() = 0;
  std::shared_ptr<Graph> NBGraph() const { return nb_graph_; }
  virtual std::shared_ptr<ITensorHandle> AllocateTensor(
      const TensorSpec& tensor_spec, void* data = nullptr, uint32_t size = 0) = 0;
  virtual bool IsXringNnrtExecutable() const { return false; }

 protected:
  std::weak_ptr<IExecutor> executor_;
  std::shared_ptr<Context> context_;
  std::shared_ptr<Graph> nb_graph_;
  std::vector<std::shared_ptr<ITensorHandle>> input_handles_;
  std::vector<std::shared_ptr<ITensorHandle>> output_handles_;
};

class IExecutor {
 public:
  using task = std::weak_ptr<IExecutable>;
  virtual ~IExecutor() = default;
  virtual bool Submit(const std::shared_ptr<IExecutable>& executable,
                      const std::shared_ptr<IExecutable>& ref,
                      bool after = true) = 0;
  virtual bool Trigger(bool async = false) = 0;
  virtual std::shared_ptr<IExecutable> CreateExecutable(
      const std::vector<char>& network_binary,
      size_t inputs_num, size_t outputs_num) = 0;
  virtual std::shared_ptr<IExecutable> Compile(const std::shared_ptr<Graph>& graph) = 0;
  virtual std::vector<char> CompileToBinary(const std::shared_ptr<Graph>& graph) = 0;

  virtual std::shared_ptr<IDevice> Device() const { return device_; }
  virtual std::shared_ptr<Context> Contex() const { return context_; }
  virtual uint32_t CoreIndex() const { return core_index_; }
  virtual uint32_t CoreCount() const { return core_count_; }

 protected:
  std::vector<task> tasks_;
  std::shared_ptr<IDevice> device_;
  std::shared_ptr<Context> context_;
  uint32_t core_index_ = 0;
  uint32_t core_count_ = 0;
};

class IDevice {
 public:
  using device_id_t = uint32_t;
  typedef bool (*async_callback)(const void*);
  virtual ~IDevice() = default;
  virtual bool Submit(const std::shared_ptr<Graph>& graph) = 0;
  virtual bool Trigger(bool async = false, async_callback cb = nullptr) = 0;
  device_id_t Id() const { return device_id_; }
  virtual void WaitDeviceIdle() = 0;
  virtual bool DeviceExit() = 0;
  uint32_t CoreCount() const { return core_count_; }
  virtual std::shared_ptr<IExecutor> CreateExecutor(
      const int32_t core_index = 0,
      const int32_t core_count = -1,
      const std::shared_ptr<Context>& context = nullptr) = 0;
  TIM_VX_XRING_API static std::vector<std::shared_ptr<IDevice>> Enumerate();

 protected:
  device_id_t device_id_ = 0;
  uint32_t core_count_ = 0;
};

/* ---------------- XRING O1 Pure Open-Source NNRT Backend ---------------- */

/* Upstream TIM-VX@702715d714 custom_ops.def exact 9 custom op names (Blueprint 3.1). */
TIM_VX_XRING_API const char* XringTimVxCustomOpName(uint32_t op_id);
TIM_VX_XRING_API bool XringTimVxOpSupported(uint32_t op_id);

class XringNnrtDevice;
class XringNnrtExecutor;
class XringNnrtExecutable;

class TIM_VX_XRING_API XringNnrtDmaBufTensorHandle : public ITensorHandle {
 public:
  ~XringNnrtDmaBufTensorHandle() override;

  bool CopyDataToTensor(const void* data, uint32_t size_in_bytes) override;
  bool CopyDataFromTensor(void* data) override;
  bool IsXringNnrtHandle() const override { return true; }

  uint32_t BufHandle() const { return buf_info_.handle; }
  uint32_t Offset() const { return offset_; }
  uint32_t DataLength() const { return data_length_; }
  int32_t  MappedFd() const { return mapped_fd_; }
  bool     IsZeroCopyDmaBuf() const { return is_dmabuf_; }
  bool     IsGuard4kEnabled() const { return buf_info_.guard_4k; }
  uint32_t MapFlags() const { return buf_info_.map_flags; }
  uint32_t IommuProt() const { return buf_info_.iommu_prot; }
  uint32_t VipDa() const { return buf_info_.vip_da; }
  uint32_t McuDa() const { return buf_info_.mcu_da; }
  std::shared_ptr<XringNnrtDevice> OwnerDevice() const { return dev_; }
  uint64_t OwnerSessionId() const { return owner_session_id_; }
  bool     HasBackingId() const { return has_backing_id_; }
  uint64_t BackingDev() const { return backing_dev_; }
  uint64_t BackingIno() const { return backing_ino_; }

 private:
  friend class XringNnrtExecutable;
  XringNnrtDmaBufTensorHandle(std::shared_ptr<XringNnrtDevice> dev,
                              const TensorSpec& spec,
                              const struct xring_npu_buf_info& binfo,
                              int32_t owned_dup_fd,
                              uint32_t offset,
                              uint32_t data_length,
                              bool is_dmabuf,
                              const struct xring_npu_dmabuf& owned_dmabuf);

  std::shared_ptr<XringNnrtDevice> dev_;
  uint64_t owner_session_id_ = 0u;
  struct xring_npu_buf_info buf_info_{};
  struct xring_npu_dmabuf owned_dmabuf_{-1, 0u, nullptr};
  int32_t owned_dup_fd_ = -1;
  int32_t mapped_fd_ = -1;
  uint32_t offset_ = 0;
  uint32_t data_length_ = 0;
  bool is_dmabuf_ = false;
  bool has_backing_id_ = false;
  uint64_t backing_dev_ = 0u;
  uint64_t backing_ino_ = 0u;
};

class TIM_VX_XRING_API XringNnrtExecutable : public IExecutable {
 public:
  ~XringNnrtExecutable() override;

  void SetInput(const std::shared_ptr<ITensorHandle>& th) override;
  void SetOutput(const std::shared_ptr<ITensorHandle>& th) override;
  void SetInputs(const std::vector<std::shared_ptr<ITensorHandle>>& ths) override;
  void SetOutputs(const std::vector<std::shared_ptr<ITensorHandle>>& ths) override;

  /* P0-5 explicit override fixing upstream platform.h:122 GetOutputs() bug! */
  std::vector<std::shared_ptr<ITensorHandle>> GetOutputs() override;

  bool Submit(const std::shared_ptr<IExecutable>& ref, bool after = true) override;
  bool Trigger(bool async = false) override;
  bool Verify() override;
  bool IsXringNnrtExecutable() const override { return true; }

  /* Real DMA-BUF tensor allocation (fails closed on POSIX without synthetic fallback). */
  std::shared_ptr<ITensorHandle> AllocateTensor(
      const TensorSpec& tensor_spec, void* data = nullptr, uint32_t size = 0) override;

  /*
   * P0-5 zero-copy DMA-BUF import extension:
   * - Forces XRING_NPU_MAP_FLAG_ALL (0x7) and guard_4k = true (hpc_mem.c:555-556 quirk).
   * - Lifts fd < 16 via fcntl(F_DUPFD_CLOEXEC, 16) when dup_lift_low_fd is true
   *   (preventing hpc_rpmsg.c:477 cross-type OCM IDR 1..15 unmap collision).
   * - Enforces IOMMU_READ for INPUT tensors and IOMMU_WRITE for OUTPUT tensors.
   */
  std::shared_ptr<ITensorHandle> ImportDmaBufTensor(
      const TensorSpec& tensor_spec,
      const DmaBufferDesc& dma_desc,
      uint32_t offset = 0,
      uint32_t size = 0,
      bool dup_lift_low_fd = true);

  bool ExportModelCache(std::vector<char>& out_binary) const;
  int  LastError() const { return last_err_; }
  const struct xring_npu_job_info& LastJobInfo() const { return last_job_; }
  const struct xring_npu_nbg_info& NbgInfo() const { return nbg_info_; }
  std::shared_ptr<XringNnrtDevice> OwnerDevice() const { return dev_; }
  uint64_t OwnerSessionId() const { return owner_session_id_; }
  bool IsValid() const;

 private:
  friend class XringNnrtExecutor;
  XringNnrtExecutable(std::shared_ptr<XringNnrtDevice> dev,
                      std::weak_ptr<IExecutor> exec,
                      struct xring_npu_nnrt_prepared_model* prepared,
                      const struct xring_npu_nbg_info& info);

  std::shared_ptr<XringNnrtDevice> dev_;
  uint64_t owner_session_id_ = 0u;
  struct xring_npu_nnrt_prepared_model* prepared_ = nullptr;
  struct xring_npu_nbg_info nbg_info_{};
  struct xring_npu_job_info last_job_{};
  bool verified_ = false;
  int last_err_ = 0;
};

class TIM_VX_XRING_API XringNnrtExecutor : public IExecutor,
                                           public std::enable_shared_from_this<XringNnrtExecutor> {
 public:
  ~XringNnrtExecutor() override;

  bool Submit(const std::shared_ptr<IExecutable>& executable,
              const std::shared_ptr<IExecutable>& ref,
              bool after = true) override;
  bool Trigger(bool async = false) override;

  std::shared_ptr<IExecutable> CreateExecutable(
      const std::vector<char>& network_binary,
      size_t inputs_num, size_t outputs_num) override;

  /*
   * P0-6 external SHA-256 sidecar verification entry point:
   * Verifies SHA-256 of untouched network_binary against expected_sha256_hex
   * BEFORE preparing the model (never requires or writes in-place "XCRC").
   */
  std::shared_ptr<IExecutable> CreateExecutableWithSha256(
      const std::vector<char>& network_binary,
      const std::string& expected_sha256_hex,
      size_t inputs_num,
      size_t outputs_num,
      enum xring_npu_nnrt_perf_mode perf_mode = XRING_NPU_NNRT_PERF_HIGH,
      enum xring_npu_nnrt_priority priority = XRING_NPU_NNRT_PRIO_MEDIUM);

  /* Zero-blob runtime refuses live OpenVX graph compilation Fail-Closed. */
  std::shared_ptr<IExecutable> Compile(const std::shared_ptr<Graph>& graph) override;
  std::vector<char> CompileToBinary(const std::shared_ptr<Graph>& graph) override;

  int LastError() const { return last_err_; }
  size_t PendingTaskCount() const { return owned_tasks_.size(); }

 private:
  friend class XringNnrtDevice;
  XringNnrtExecutor(std::shared_ptr<XringNnrtDevice> dev,
                    uint32_t core_index,
                    uint32_t core_count);
  std::shared_ptr<IExecutable> CreateExecutableImpl(
      const std::vector<char>& network_binary,
      const std::string& expected_sha256_hex,
      bool require_sha256,
      size_t inputs_num,
      size_t outputs_num,
      enum xring_npu_nnrt_perf_mode perf_mode,
      enum xring_npu_nnrt_priority priority);

  std::shared_ptr<XringNnrtDevice> xring_dev_;
  std::vector<std::shared_ptr<IExecutable>> owned_tasks_;
  int last_err_ = 0;
};

class TIM_VX_XRING_API XringNnrtDevice : public IDevice,
                                         public std::enable_shared_from_this<XringNnrtDevice> {
 public:
  /* Open XRING O1 NNRT device (pass NULL cfg for POSIX /dev/hpc-*, or injectable mock ops). */
  static std::shared_ptr<XringNnrtDevice> Open(const struct xring_npu_session_cfg* cfg = nullptr);
  ~XringNnrtDevice() override;

  bool Submit(const std::shared_ptr<Graph>& graph) override;
  bool Trigger(bool async = false, async_callback cb = nullptr) override;
  void WaitDeviceIdle() override;
  bool DeviceExit() override;

  std::shared_ptr<IExecutor> CreateExecutor(
      const int32_t core_index = 0,
      const int32_t core_count = -1,
      const std::shared_ptr<Context>& context = nullptr) override;

  bool QueryCaps(struct xring_npu_nnrt_caps* out_caps) const;
  bool ProbeDeviceInfo(struct xring_npu_device_info* out_info) const;
  struct xring_npu_nnrt_device* RawNnrtDevice() const { return nnrt_dev_; }
  struct xring_npu_session* RawSession() const;
  uint64_t SessionId() const;
  bool IsMockSession() const;
  int LastError() const { return last_err_; }

 private:
  XringNnrtDevice(struct xring_npu_nnrt_device* dev, uint32_t cores);

  struct xring_npu_nnrt_device* nnrt_dev_ = nullptr;
  uint64_t session_id_ = 0u;
  int last_err_ = 0;
};

/*
 * P0-5 platform_dispatch registry: decouples IDevice::Enumerate() from
 * upstream native.cc/ovxlib so pure open-source runtime has zero OpenVX refs.
 */
namespace platform_dispatch {
TIM_VX_XRING_API void SetSessionConfigForEnumerate(const struct xring_npu_session_cfg* cfg);
TIM_VX_XRING_API std::vector<std::shared_ptr<IDevice>> EnumerateDevices();
}  // namespace platform_dispatch

}  // namespace platform
}  // namespace vx
}  // namespace tim

#endif  // TIM_VX_XRING_NNRT_ADAPTER_H_
