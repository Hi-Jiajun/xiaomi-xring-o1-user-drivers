/* SPDX-License-Identifier: Apache-2.0 OR MIT */
/*
 * tim_vx_xring_nnrt_adapter.cc - Pure open-source C++14 TIM-VX platform backend
 * backed exclusively by libxring_npu_nnrt (zero VX/vx.h, zero ovxlib, zero
 * proprietary libraries, zero abort/assert/fchmod/emutls).
 *
 * Implements Errata P0-4, P0-5, and P0-6:
 *  - Decoupled platform_dispatch::EnumerateDevices() (no native.cc coupling)
 *  - Explicit XringNnrtExecutable::GetOutputs() override returning output_handles_
 *  - Zero-copy XringNnrtExecutable::ImportDmaBufTensor() with guard_4k=true and
 *    fd>=16 dup-lifting (closed on handle destruction -> fd_delta == 0)
 *  - External SHA-256 sidecar verification (zero in-place "XCRC" write)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "tim_vx_xring_nnrt_adapter.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <cstring>
#include <limits>
#include <unistd.h>

namespace tim {
namespace vx {

namespace {

static uint32_t DataTypeBits(DataType dt) {
  switch (dt) {
    case DataType::INT4:
    case DataType::UINT4:
      return 4u;
    case DataType::INT8:
    case DataType::UINT8:
    case DataType::BOOL8:
      return 8u;
    case DataType::INT16:
    case DataType::UINT16:
    case DataType::FLOAT16:
    case DataType::BFLOAT16:
      return 16u;
    case DataType::INT32:
    case DataType::UINT32:
    case DataType::FLOAT32:
      return 32u;
    case DataType::INT64:
    case DataType::UINT64:
    case DataType::FLOAT64:
      return 64u;
    default:
      return 0u;
  }
}

static enum xring_npu_nnrt_data_type ToNnrtDtype(DataType dt) {
  switch (dt) {
    case DataType::BOOL8:    return XRING_NPU_NNRT_DTYPE_BOOL;
    case DataType::INT8:     return XRING_NPU_NNRT_DTYPE_INT8;
    case DataType::INT16:    return XRING_NPU_NNRT_DTYPE_INT16;
    case DataType::INT32:    return XRING_NPU_NNRT_DTYPE_INT32;
    case DataType::INT64:    return XRING_NPU_NNRT_DTYPE_INT64;
    case DataType::UINT8:    return XRING_NPU_NNRT_DTYPE_UINT8;
    case DataType::UINT16:   return XRING_NPU_NNRT_DTYPE_UINT16;
    case DataType::UINT32:   return XRING_NPU_NNRT_DTYPE_UINT32;
    case DataType::UINT64:   return XRING_NPU_NNRT_DTYPE_UINT64;
    case DataType::FLOAT16:  return XRING_NPU_NNRT_DTYPE_FLOAT16;
    case DataType::FLOAT32:  return XRING_NPU_NNRT_DTYPE_FLOAT32;
    case DataType::FLOAT64:  return XRING_NPU_NNRT_DTYPE_FLOAT64;
    case DataType::BFLOAT16: return XRING_NPU_NNRT_DTYPE_BFLOAT16;
    case DataType::INT4:     return XRING_NPU_NNRT_DTYPE_INT4;
    case DataType::UINT4:    return XRING_NPU_NNRT_DTYPE_UINT4;
    default:                 return XRING_NPU_NNRT_DTYPE_UNKNOWN;
  }
}

static uint32_t AlignUp4K(uint64_t bytes) {
  if (bytes == 0u) return XRING_NPU_PAGE_SIZE;
  uint64_t aligned = (bytes + (XRING_NPU_PAGE_SIZE - 1u)) & ~uint64_t(XRING_NPU_PAGE_SIZE - 1u);
  if (aligned > std::numeric_limits<uint32_t>::max()) return 0u;
  return static_cast<uint32_t>(aligned);
}

static bool ConstantTimeEq32(const uint8_t a[32], const uint8_t b[32]) {
  uint8_t diff = 0u;
  for (size_t i = 0; i < 32u; ++i) {
    diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  }
  return diff == 0u;
}

/* Upstream TIM-VX@702715d714 custom/custom_ops.def exact 9 custom operator names. */
static const char* const kUpstreamCustomOps[XRING_NPU_NNRT_CUSTOM_OP_COUNT] = {
    "CUSTOM_SOFTMAX",
    "CUSTOM_AINR_DENOISE_POSTPROCESS",
    "CUSTOM_WARP_AFFINE",
    "CUSTOM_WARP_PERSPECTIVE",
    "CUSTOM_SAMPLE",
    "CUSTOM_TINY_YOLOV4_POSTPROCESS",
    "CUSTOM_TINY_YOLOV4_POSTPROCESS_CONFIDENCE",
    "CUSTOM_TINY_YOLOV4_POSTPROCESS_BOX",
    "CUSTOM_LETTERBOX",
};

static pthread_mutex_t g_dispatch_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_has_custom_cfg = false;
static struct xring_npu_session_cfg g_custom_cfg{};
static struct xring_npu_dev_ops g_custom_ops{};
static bool g_has_custom_ops = false;
static bool g_has_dev_root = false;
static char g_dev_root_buf[XRING_NPU_PATH_MAX]{};
static bool g_has_sysfs_dir = false;
static char g_sysfs_dir_buf[XRING_NPU_PATH_MAX]{};

static bool AttrToIommuProt(TensorAttribute attr, uint32_t* out_prot) {
  uint32_t prot = XRING_NPU_IOMMU_CACHE | XRING_NPU_IOMMU_NOEXEC;
  switch (attr) {
    case TensorAttribute::INPUT:
    case TensorAttribute::CONSTANT:
      prot |= XRING_NPU_IOMMU_READ;
      break;
    case TensorAttribute::OUTPUT:
      prot |= XRING_NPU_IOMMU_WRITE;
      break;
    case TensorAttribute::VARIABLE:
    case TensorAttribute::TRANSIENT:
      prot |= XRING_NPU_IOMMU_READ | XRING_NPU_IOMMU_WRITE;
      break;
    default:
      return false;
  }
  *out_prot = prot;
  return true;
}

static pthread_mutex_t g_synth_fd_lock = PTHREAD_MUTEX_INITIALIZER;
static int32_t g_next_host_fd = 10000;

static int32_t AllocSyntheticHostFd() {
  pthread_mutex_lock(&g_synth_fd_lock);
  int32_t fd = g_next_host_fd++;
  if (g_next_host_fd > 1000000) g_next_host_fd = 10000;
  pthread_mutex_unlock(&g_synth_fd_lock);
  return fd;
}

}  // namespace

int64_t TensorSpec::GetElementNum() const {
  if (shape_.empty() || shape_.size() > XRING_NPU_NBG_MAX_DIMS) return -1;
  uint64_t elems = 1u;
  for (size_t i = 0; i < shape_.size(); ++i) {
    uint64_t d = shape_[i];
    if (d == 0u) return -1;
    if (elems > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) / d) return -1;
    elems *= d;
  }
  return static_cast<int64_t>(elems);
}

int64_t TensorSpec::GetByteSize() const {
  int64_t elems = GetElementNum();
  uint32_t bits = DataTypeBits(datatype_);
  if (elems <= 0 || bits == 0u) return -1;
  uint64_t ue = static_cast<uint64_t>(elems);
  if (bits == 4u) {
    uint64_t bytes = (ue + 1u) / 2u;
    return (bytes > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
               ? -1
               : static_cast<int64_t>(bytes);
  }
  uint64_t bpe = bits / 8u;
  if (ue > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) / bpe) return -1;
  return static_cast<int64_t>(ue * bpe);
}

namespace platform {

const char* XringTimVxCustomOpName(uint32_t op_id) {
  if (op_id < XRING_NPU_NNRT_PRIMARY_OP_COUNT || op_id >= XRING_NPU_NNRT_TOTAL_OP_COUNT) {
    return nullptr;
  }
  return kUpstreamCustomOps[op_id - XRING_NPU_NNRT_PRIMARY_OP_COUNT];
}

bool XringTimVxOpSupported(uint32_t op_id) {
  bool supported = false;
  if (xring_npu_nnrt_get_supported_ops(&op_id, 1u, &supported) != 0) {
    return false;
  }
  return supported;
}

/* ---------------- XringNnrtDmaBufTensorHandle ---------------- */

XringNnrtDmaBufTensorHandle::XringNnrtDmaBufTensorHandle(
    std::shared_ptr<XringNnrtDevice> dev,
    const TensorSpec& spec,
    const struct xring_npu_buf_info& binfo,
    int32_t owned_dup_fd,
    uint32_t offset,
    uint32_t data_length,
    bool is_dmabuf,
    std::vector<uint8_t> host_backing)
    : dev_(std::move(dev)),
      buf_info_(binfo),
      owned_dup_fd_(owned_dup_fd),
      mapped_fd_(binfo.fd),
      offset_(offset),
      data_length_(data_length),
      is_dmabuf_(is_dmabuf),
      host_backing_(std::move(host_backing)) {
  spec_ = spec;
}

XringNnrtDmaBufTensorHandle::~XringNnrtDmaBufTensorHandle() {
  if (dev_ && dev_->RawSession() && buf_info_.handle != 0u) {
    (void)xring_npu_buf_unmap(dev_->RawSession(), buf_info_.handle);
    buf_info_.handle = 0u;
  }
  if (owned_dup_fd_ >= 0) {
    (void)close(owned_dup_fd_);
    owned_dup_fd_ = -1;
  }
}

bool XringNnrtDmaBufTensorHandle::CopyDataToTensor(const void* data, uint32_t size_in_bytes) {
  if (!data || size_in_bytes == 0u || size_in_bytes > data_length_) return false;
  if (is_dmabuf_) {
    /* Fail-Closed: zero-copy DMA-BUF tensors must be written via DMA-BUF mmap/sync, not hidden no-op copy. */
    return false;
  }
  if (host_backing_.size() < size_in_bytes) return false;
  std::memcpy(host_backing_.data(), data, size_in_bytes);
  return true;
}

bool XringNnrtDmaBufTensorHandle::CopyDataFromTensor(void* data) {
  if (!data || data_length_ == 0u) return false;
  if (is_dmabuf_) {
    /* Fail-Closed: zero-copy DMA-BUF tensors must be read via DMA-BUF mmap/sync, not hidden no-op copy. */
    return false;
  }
  if (host_backing_.size() < data_length_) return false;
  std::memcpy(data, host_backing_.data(), data_length_);
  return true;
}

/* ---------------- XringNnrtExecutable ---------------- */

XringNnrtExecutable::XringNnrtExecutable(
    std::shared_ptr<XringNnrtDevice> dev,
    std::weak_ptr<IExecutor> exec,
    struct xring_npu_nnrt_prepared_model* prepared,
    const struct xring_npu_nbg_info& info)
    : dev_(std::move(dev)), prepared_(prepared), nbg_info_(info) {
  executor_ = std::move(exec);
  std::memset(&last_job_, 0, sizeof(last_job_));
}

XringNnrtExecutable::~XringNnrtExecutable() {
  input_handles_.clear();
  output_handles_.clear();
  if (prepared_) {
    (void)xring_npu_nnrt_prepared_destroy(prepared_);
    prepared_ = nullptr;
  }
}

void XringNnrtExecutable::SetInput(const std::shared_ptr<ITensorHandle>& th) {
  verified_ = false;
  if (th) input_handles_.push_back(th);
}

void XringNnrtExecutable::SetOutput(const std::shared_ptr<ITensorHandle>& th) {
  verified_ = false;
  if (th) output_handles_.push_back(th);
}

void XringNnrtExecutable::SetInputs(const std::vector<std::shared_ptr<ITensorHandle>>& ths) {
  verified_ = false;
  input_handles_ = ths;
}

void XringNnrtExecutable::SetOutputs(const std::vector<std::shared_ptr<ITensorHandle>>& ths) {
  verified_ = false;
  output_handles_ = ths;
}

std::vector<std::shared_ptr<ITensorHandle>> XringNnrtExecutable::GetOutputs() {
  /* Explicit P0-5 fix for upstream platform.h:122 bug returning input_handles_. */
  return output_handles_;
}

std::shared_ptr<ITensorHandle> XringNnrtExecutable::AllocateTensor(
    const TensorSpec& tensor_spec, void* data, uint32_t size) {
  last_err_ = 0;
  if (!dev_ || !dev_->RawSession()) {
    last_err_ = -ENODEV;
    return nullptr;
  }
  int64_t spec_bytes = tensor_spec.GetByteSize();
  if (spec_bytes <= 0 || spec_bytes > XRING_NPU_NBG_MAX_TENSOR_BYTES) {
    last_err_ = -EINVAL;
    return nullptr;
  }
  uint32_t req_len = (size > 0u) ? size : static_cast<uint32_t>(spec_bytes);
  if (req_len < static_cast<uint32_t>(spec_bytes) || req_len > XRING_NPU_NBG_MAX_TENSOR_BYTES) {
    last_err_ = (req_len > XRING_NPU_NBG_MAX_TENSOR_BYTES) ? -ENOMEM : -EINVAL;
    return nullptr;
  }
  uint32_t aligned = AlignUp4K(req_len);
  if (aligned == 0u) {
    last_err_ = -EOVERFLOW;
    return nullptr;
  }

  uint32_t prot = 0u;
  if (!AttrToIommuProt(tensor_spec.attr_, &prot)) {
    last_err_ = -EINVAL;
    return nullptr;
  }

  std::vector<uint8_t> backing(req_len, 0u);
  if (data) {
    std::memcpy(backing.data(), data, req_len);
  }

  struct xring_npu_buf_info binfo{};
  int32_t synth_fd = AllocSyntheticHostFd();
  int rc = xring_npu_buf_map_dmabuf(dev_->RawSession(), synth_fd, aligned,
                                    XRING_NPU_MAP_FLAG_ALL, prot, true, &binfo);
  if (rc != 0) {
    last_err_ = rc;
    return nullptr;
  }

  return std::shared_ptr<XringNnrtDmaBufTensorHandle>(
      new XringNnrtDmaBufTensorHandle(dev_, tensor_spec, binfo, -1, 0u, req_len,
                                      false, std::move(backing)));
}

std::shared_ptr<ITensorHandle> XringNnrtExecutable::ImportDmaBufTensor(
    const TensorSpec& tensor_spec,
    const DmaBufferDesc& dma_desc,
    uint32_t offset,
    uint32_t size,
    bool dup_lift_low_fd) {
  last_err_ = 0;
  if (!dev_ || !dev_->RawSession()) {
    last_err_ = -ENODEV;
    return nullptr;
  }
  if (dma_desc.fd < 0 || dma_desc.fd > std::numeric_limits<int32_t>::max()) {
    last_err_ = -EBADF;
    return nullptr;
  }
  int64_t spec_bytes = tensor_spec.GetByteSize();
  if (spec_bytes <= 0 || spec_bytes > XRING_NPU_NBG_MAX_TENSOR_BYTES) {
    last_err_ = -EINVAL;
    return nullptr;
  }
  uint32_t req_len = (size > 0u) ? size : static_cast<uint32_t>(spec_bytes);
  if (req_len < static_cast<uint32_t>(spec_bytes) || req_len > XRING_NPU_NBG_MAX_TENSOR_BYTES) {
    last_err_ = (req_len > XRING_NPU_NBG_MAX_TENSOR_BYTES) ? -ENOMEM : -EINVAL;
    return nullptr;
  }
  uint64_t total_end = static_cast<uint64_t>(offset) + static_cast<uint64_t>(req_len);
  if (total_end < static_cast<uint64_t>(offset) || total_end > XRING_NPU_NBG_MAX_POOL_BYTES) {
    last_err_ = (total_end < static_cast<uint64_t>(offset)) ? -EOVERFLOW : -ENOMEM;
    return nullptr;
  }
  uint32_t aligned = AlignUp4K(total_end);
  if (aligned == 0u) {
    last_err_ = -EOVERFLOW;
    return nullptr;
  }

  uint32_t prot = 0u;
  if (!AttrToIommuProt(tensor_spec.attr_, &prot)) {
    last_err_ = -EINVAL;
    return nullptr;
  }

  int32_t raw_fd = static_cast<int32_t>(dma_desc.fd);
  int32_t map_fd = raw_fd;
  int32_t owned_dup = -1;

  /*
   * Lift low fd (<16) via F_DUPFD_CLOEXEC to prevent hpc_rpmsg.c:477 OCM IDR 1..15 collision.
   * Strictly Fail-Closed on ANY fcntl failure (including EBADF): never pass a closed/invalid
   * low fd (<16) down to the kernel driver.
   */
  if (dup_lift_low_fd && raw_fd < XRING_NPU_OCM_IDR_MAX_EXCL) {
    int lifted = fcntl(raw_fd, F_DUPFD_CLOEXEC, XRING_NPU_OCM_IDR_MAX_EXCL);
    if (lifted < XRING_NPU_OCM_IDR_MAX_EXCL) {
      last_err_ = (errno != 0) ? -errno : -EBADF;
      return nullptr;
    }
    map_fd = lifted;
    owned_dup = lifted;
  }

  struct xring_npu_buf_info binfo{};
  int rc = xring_npu_buf_map_dmabuf(dev_->RawSession(), map_fd, aligned,
                                    XRING_NPU_MAP_FLAG_ALL, prot,
                                    /*guard_4k=*/true, &binfo);
  if (rc != 0) {
    if (owned_dup >= 0) (void)close(owned_dup);
    last_err_ = rc;
    return nullptr;
  }

  return std::shared_ptr<XringNnrtDmaBufTensorHandle>(
      new XringNnrtDmaBufTensorHandle(dev_, tensor_spec, binfo, owned_dup,
                                      offset, req_len, true, std::vector<uint8_t>()));
}

bool XringNnrtExecutable::Verify() {
  last_err_ = 0;
  verified_ = false;
  if (!prepared_ || !dev_) {
    last_err_ = -EINVAL;
    return false;
  }
  if (input_handles_.size() != nbg_info_.input_count ||
      output_handles_.size() != nbg_info_.output_count) {
    last_err_ = -EINVAL;
    return false;
  }
  for (size_t i = 0; i < input_handles_.size(); ++i) {
    if (!input_handles_[i] || !input_handles_[i]->IsXringNnrtHandle()) {
      last_err_ = -EINVAL;
      return false;
    }
    auto h = std::static_pointer_cast<XringNnrtDmaBufTensorHandle>(input_handles_[i]);
    if (h->BufHandle() == 0u) {
      last_err_ = -EINVAL;
      return false;
    }
    if ((h->IommuProt() & XRING_NPU_IOMMU_READ) == 0u) {
      last_err_ = -EACCES;
      return false;
    }
    const auto& spec = h->GetSpec();
    if (ToNnrtDtype(spec.datatype_) != xring_npu_format_to_nnrt_dtype(nbg_info_.inputs[i].format) ||
        spec.shape_.size() != nbg_info_.inputs[i].dim_count ||
        h->DataLength() < nbg_info_.inputs[i].byte_size) {
      last_err_ = -EINVAL;
      return false;
    }
    for (size_t d = 0; d < spec.shape_.size(); ++d) {
      if (spec.shape_[d] != nbg_info_.inputs[i].dims[d]) {
        last_err_ = -EINVAL;
        return false;
      }
    }
  }
  for (size_t i = 0; i < output_handles_.size(); ++i) {
    if (!output_handles_[i] || !output_handles_[i]->IsXringNnrtHandle()) {
      last_err_ = -EINVAL;
      return false;
    }
    auto h = std::static_pointer_cast<XringNnrtDmaBufTensorHandle>(output_handles_[i]);
    if (h->BufHandle() == 0u) {
      last_err_ = -EINVAL;
      return false;
    }
    if ((h->IommuProt() & XRING_NPU_IOMMU_WRITE) == 0u) {
      last_err_ = -EACCES;
      return false;
    }
    const auto& spec = h->GetSpec();
    if (ToNnrtDtype(spec.datatype_) != xring_npu_format_to_nnrt_dtype(nbg_info_.outputs[i].format) ||
        spec.shape_.size() != nbg_info_.outputs[i].dim_count ||
        h->DataLength() < nbg_info_.outputs[i].byte_size) {
      last_err_ = -EINVAL;
      return false;
    }
    for (size_t d = 0; d < spec.shape_.size(); ++d) {
      if (spec.shape_[d] != nbg_info_.outputs[i].dims[d]) {
        last_err_ = -EINVAL;
        return false;
      }
    }
  }
  verified_ = true;
  return true;
}

bool XringNnrtExecutable::Submit(const std::shared_ptr<IExecutable>& ref, bool after) {
  auto exec = executor_.lock();
  if (!exec) {
    last_err_ = -ENODEV;
    return false;
  }
  return exec->Submit(shared_from_this(), ref, after);
}

bool XringNnrtExecutable::Trigger(bool async) {
  (void)async;
  last_err_ = 0;
  if (!prepared_ || !dev_) {
    last_err_ = -EINVAL;
    return false;
  }
  if (!Verify()) {
    return false;
  }

  std::vector<struct xring_npu_nnrt_io_tensor> ins(input_handles_.size());
  std::vector<struct xring_npu_nnrt_io_tensor> outs(output_handles_.size());

  for (size_t i = 0; i < input_handles_.size(); ++i) {
    auto h = std::static_pointer_cast<XringNnrtDmaBufTensorHandle>(input_handles_[i]);
    const auto& spec = h->GetSpec();
    std::memset(&ins[i], 0, sizeof(ins[i]));
    ins[i].data_type = ToNnrtDtype(spec.datatype_);
    ins[i].layout = XRING_NPU_NNRT_LAYOUT_NHWC;
    ins[i].dim_count = static_cast<uint32_t>(spec.shape_.size());
    for (size_t d = 0; d < spec.shape_.size(); ++d) ins[i].dims[d] = spec.shape_[d];
    ins[i].buf_handle = h->BufHandle();
    ins[i].offset = h->Offset();
    ins[i].data_length = h->DataLength();
  }
  for (size_t i = 0; i < output_handles_.size(); ++i) {
    auto h = std::static_pointer_cast<XringNnrtDmaBufTensorHandle>(output_handles_[i]);
    const auto& spec = h->GetSpec();
    std::memset(&outs[i], 0, sizeof(outs[i]));
    outs[i].data_type = ToNnrtDtype(spec.datatype_);
    outs[i].layout = XRING_NPU_NNRT_LAYOUT_NHWC;
    outs[i].dim_count = static_cast<uint32_t>(spec.shape_.size());
    for (size_t d = 0; d < spec.shape_.size(); ++d) outs[i].dims[d] = spec.shape_[d];
    outs[i].buf_handle = h->BufHandle();
    outs[i].offset = h->Offset();
    outs[i].data_length = h->DataLength();
  }

  struct xring_npu_job_info job{};
  int rc = xring_npu_nnrt_run(prepared_,
                              ins.data(), static_cast<uint32_t>(ins.size()),
                              outs.data(), static_cast<uint32_t>(outs.size()),
                              &job);
  if (rc != 0) {
    last_err_ = rc;
    return false;
  }
  last_job_ = job;
  return true;
}

bool XringNnrtExecutable::ExportModelCache(std::vector<char>& out_binary) const {
  if (!prepared_) return false;
  size_t need = 0u;
  if (xring_npu_nnrt_export_cache(prepared_, nullptr, 0u, &need) != 0 || need == 0u) {
    return false;
  }
  out_binary.resize(need);
  size_t got = 0u;
  if (xring_npu_nnrt_export_cache(prepared_,
                                  reinterpret_cast<uint8_t*>(out_binary.data()),
                                  need, &got) != 0 || got != need) {
    out_binary.clear();
    return false;
  }
  return true;
}

/* ---------------- XringNnrtExecutor ---------------- */

XringNnrtExecutor::XringNnrtExecutor(std::shared_ptr<XringNnrtDevice> dev,
                                     uint32_t core_index,
                                     uint32_t core_count)
    : xring_dev_(std::move(dev)) {
  device_ = xring_dev_;
  core_index_ = core_index;
  core_count_ = core_count;
}

XringNnrtExecutor::~XringNnrtExecutor() {
  tasks_.clear();
}

bool XringNnrtExecutor::Submit(const std::shared_ptr<IExecutable>& executable,
                               const std::shared_ptr<IExecutable>& ref,
                               bool after) {
  last_err_ = 0;
  if (!executable) {
    last_err_ = -EINVAL;
    return false;
  }
  if (!ref) {
    tasks_.push_back(executable);
    return true;
  }
  for (auto it = tasks_.begin(); it != tasks_.end(); ++it) {
    if (it->lock() == ref) {
      if (after) {
        tasks_.insert(it + 1, executable);
      } else {
        tasks_.insert(it, executable);
      }
      return true;
    }
  }
  last_err_ = -ENOENT;
  return false;
}

bool XringNnrtExecutor::Trigger(bool async) {
  last_err_ = 0;
  bool all_ok = true;
  for (size_t i = 0; i < tasks_.size(); ++i) {
    auto ex = tasks_[i].lock();
    if (!ex) continue;
    if (!ex->Trigger(async)) {
      all_ok = false;
      if (ex->IsXringNnrtExecutable()) {
        auto xex = std::static_pointer_cast<XringNnrtExecutable>(ex);
        last_err_ = xex->LastError();
      } else {
        last_err_ = -EIO;
      }
      break;
    }
  }
  tasks_.clear();
  return all_ok;
}

std::shared_ptr<IExecutable> XringNnrtExecutor::CreateExecutable(
    const std::vector<char>& network_binary,
    size_t inputs_num, size_t outputs_num) {
  return CreateExecutableImpl(network_binary, std::string(), /*require_sha256=*/false,
                              inputs_num, outputs_num,
                              XRING_NPU_NNRT_PERF_HIGH, XRING_NPU_NNRT_PRIO_MEDIUM);
}

std::shared_ptr<IExecutable> XringNnrtExecutor::CreateExecutableWithSha256(
    const std::vector<char>& network_binary,
    const std::string& expected_sha256_hex,
    size_t inputs_num,
    size_t outputs_num,
    enum xring_npu_nnrt_perf_mode perf_mode,
    enum xring_npu_nnrt_priority priority) {
  return CreateExecutableImpl(network_binary, expected_sha256_hex, /*require_sha256=*/true,
                              inputs_num, outputs_num, perf_mode, priority);
}

std::shared_ptr<IExecutable> XringNnrtExecutor::CreateExecutableImpl(
    const std::vector<char>& network_binary,
    const std::string& expected_sha256_hex,
    bool require_sha256,
    size_t inputs_num,
    size_t outputs_num,
    enum xring_npu_nnrt_perf_mode perf_mode,
    enum xring_npu_nnrt_priority priority) {
  last_err_ = 0;
  if (!xring_dev_ || !xring_dev_->RawNnrtDevice() || network_binary.empty()) {
    last_err_ = -EINVAL;
    return nullptr;
  }
  const uint8_t* raw = reinterpret_cast<const uint8_t*>(network_binary.data());
  size_t raw_len = network_binary.size();

  /* P0-6: verify external SHA-256 sidecar digest on untouched bytes (zero XCRC mutation). */
  if (require_sha256 || !expected_sha256_hex.empty()) {
    uint8_t exp[32]{};
    uint8_t got[32]{};
    if (expected_sha256_hex.empty() ||
        xring_npu_hex_decode(expected_sha256_hex.c_str(), exp, 32u) != 0) {
      last_err_ = -EINVAL;
      return nullptr;
    }
    xring_npu_sha256(raw, raw_len, got);
    if (!ConstantTimeEq32(exp, got)) {
      last_err_ = -EBADMSG;
      return nullptr;
    }
  }

  /* P0-6: enforce XRING_NPU_NBG_F_FORBID_XCRC & shape match BEFORE waking NPU session. */
  struct xring_npu_nbg_parse_opts pre_opts{};
  struct xring_npu_nbg_info info{};
  pre_opts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
  int pre_rc = xring_npu_nbg_parse(raw, raw_len, &pre_opts, &info);
  if (pre_rc != 0) {
    last_err_ = pre_rc;
    return nullptr;
  }
  if (info.input_count != inputs_num || info.output_count != outputs_num) {
    last_err_ = -EINVAL;
    return nullptr;
  }

  struct xring_npu_nnrt_model_config mcfg{};
  mcfg.enable_float16 = true;
  mcfg.mode = perf_mode;
  mcfg.priority = priority;
  mcfg.require_nbg_integrity = false; /* P0-6: sidecar SHA-256 replaces in-place XCRC */
  mcfg.allow_any_hw_target = false;

  struct xring_npu_nnrt_prepared_model* prep = nullptr;
  int rc = xring_npu_nnrt_prepare_from_cache(xring_dev_->RawNnrtDevice(),
                                             raw, raw_len, &mcfg, &prep);
  if (rc != 0 || !prep) {
    last_err_ = (rc != 0) ? rc : -EIO;
    return nullptr;
  }

  rc = xring_npu_nnrt_prepared_info(prep, &info);
  if (rc != 0 || info.input_count != inputs_num || info.output_count != outputs_num) {
    (void)xring_npu_nnrt_prepared_destroy(prep);
    last_err_ = (rc != 0) ? rc : -EINVAL;
    return nullptr;
  }

  /* Defense-in-depth P0-6 safety check: reject any container carrying in-place "XCRC". */
  if (info.has_xcrc) {
    (void)xring_npu_nnrt_prepared_destroy(prep);
    last_err_ = -EBADMSG;
    return nullptr;
  }

  return std::shared_ptr<XringNnrtExecutable>(
      new XringNnrtExecutable(xring_dev_, shared_from_this(), prep, info));
}

std::shared_ptr<IExecutable> XringNnrtExecutor::Compile(const std::shared_ptr<Graph>& graph) {
  (void)graph;
  /* Zero-blob runtime refuses online OpenVX graph compilation Fail-Closed (P0-4). */
  last_err_ = -ENOSYS;
  return nullptr;
}

std::vector<char> XringNnrtExecutor::CompileToBinary(const std::shared_ptr<Graph>& graph) {
  (void)graph;
  last_err_ = -ENOSYS;
  return std::vector<char>();
}

/* ---------------- XringNnrtDevice ---------------- */

XringNnrtDevice::XringNnrtDevice(struct xring_npu_nnrt_device* dev, uint32_t cores)
    : nnrt_dev_(dev) {
  device_id_ = 0u;
  core_count_ = cores;
}

XringNnrtDevice::~XringNnrtDevice() {
  (void)DeviceExit();
}

std::shared_ptr<XringNnrtDevice> XringNnrtDevice::Open(const struct xring_npu_session_cfg* cfg) {
  struct xring_npu_nnrt_device* dev = nullptr;
  if (xring_npu_nnrt_device_open(cfg, &dev) != 0 || !dev) {
    return nullptr;
  }
  struct xring_npu_nnrt_caps caps{};
  uint32_t cores = XRING_NPU_CORE_COUNT;
  if (xring_npu_nnrt_query_caps(dev, &caps) == 0 && caps.core_count > 0u) {
    cores = caps.core_count;
  }
  return std::shared_ptr<XringNnrtDevice>(new XringNnrtDevice(dev, cores));
}

bool XringNnrtDevice::Submit(const std::shared_ptr<Graph>& graph) {
  (void)graph;
  last_err_ = -ENOSYS;
  return false;
}

bool XringNnrtDevice::Trigger(bool async, async_callback cb) {
  (void)async;
  (void)cb;
  last_err_ = -ENOSYS;
  return false;
}

void XringNnrtDevice::WaitDeviceIdle() {
  if (nnrt_dev_) {
    struct xring_npu_session* s = xring_npu_nnrt_device_session(nnrt_dev_);
    if (s) {
      bool released = false;
      (void)xring_npu_session_release_idle(s, true, &released);
    }
  }
}

bool XringNnrtDevice::DeviceExit() {
  if (!nnrt_dev_) return true;
  struct xring_npu_session* s = xring_npu_nnrt_device_session(nnrt_dev_);
  if (s) {
    bool released = false;
    (void)xring_npu_session_release_idle(s, true, &released);
  }
  int rc = xring_npu_nnrt_device_close(nnrt_dev_);
  if (rc != 0) {
    last_err_ = rc;
    return false;
  }
  nnrt_dev_ = nullptr;
  return true;
}

std::shared_ptr<IExecutor> XringNnrtDevice::CreateExecutor(
    const int32_t core_index,
    const int32_t core_count,
    const std::shared_ptr<Context>& context) {
  (void)context;
  last_err_ = 0;
  if (!nnrt_dev_ || core_index < 0 || static_cast<uint32_t>(core_index) >= core_count_) {
    last_err_ = -EINVAL;
    return nullptr;
  }
  uint32_t eff_count = (core_count <= 0)
                           ? (core_count_ - static_cast<uint32_t>(core_index))
                           : static_cast<uint32_t>(core_count);
  if (eff_count == 0u || static_cast<uint32_t>(core_index) + eff_count > core_count_) {
    last_err_ = -EINVAL;
    return nullptr;
  }
  return std::shared_ptr<XringNnrtExecutor>(
      new XringNnrtExecutor(shared_from_this(), static_cast<uint32_t>(core_index), eff_count));
}

bool XringNnrtDevice::QueryCaps(struct xring_npu_nnrt_caps* out_caps) const {
  return (nnrt_dev_ && out_caps && xring_npu_nnrt_query_caps(nnrt_dev_, out_caps) == 0);
}

bool XringNnrtDevice::ProbeDeviceInfo(struct xring_npu_device_info* out_info) const {
  struct xring_npu_session* s = RawSession();
  return (s && out_info && xring_npu_session_probe_info(s, out_info) == 0);
}

struct xring_npu_session* XringNnrtDevice::RawSession() const {
  return nnrt_dev_ ? xring_npu_nnrt_device_session(nnrt_dev_) : nullptr;
}

/* ---------------- P0-5 Decoupled platform_dispatch ---------------- */

namespace platform_dispatch {

void SetSessionConfigForEnumerate(const struct xring_npu_session_cfg* cfg) {
  pthread_mutex_lock(&g_dispatch_lock);
  if (cfg) {
    g_custom_cfg = *cfg;
    if (cfg->ops) {
      g_custom_ops = *cfg->ops;
      g_custom_cfg.ops = &g_custom_ops;
      g_has_custom_ops = true;
    } else {
      g_custom_cfg.ops = nullptr;
      g_has_custom_ops = false;
    }
    if (cfg->dev_root && cfg->dev_root[0] != '\0') {
      size_t n = strnlen(cfg->dev_root, sizeof(g_dev_root_buf) - 1u);
      std::memcpy(g_dev_root_buf, cfg->dev_root, n);
      g_dev_root_buf[n] = '\0';
      g_custom_cfg.dev_root = g_dev_root_buf;
      g_has_dev_root = true;
    } else {
      g_custom_cfg.dev_root = nullptr;
      g_has_dev_root = false;
    }
    if (cfg->sysfs_devfreq_dir && cfg->sysfs_devfreq_dir[0] != '\0') {
      size_t n = strnlen(cfg->sysfs_devfreq_dir, sizeof(g_sysfs_dir_buf) - 1u);
      std::memcpy(g_sysfs_dir_buf, cfg->sysfs_devfreq_dir, n);
      g_sysfs_dir_buf[n] = '\0';
      g_custom_cfg.sysfs_devfreq_dir = g_sysfs_dir_buf;
      g_has_sysfs_dir = true;
    } else {
      g_custom_cfg.sysfs_devfreq_dir = nullptr;
      g_has_sysfs_dir = false;
    }
    g_has_custom_cfg = true;
  } else {
    g_has_custom_cfg = false;
    g_has_custom_ops = false;
    g_has_dev_root = false;
    g_has_sysfs_dir = false;
  }
  pthread_mutex_unlock(&g_dispatch_lock);
}

std::vector<std::shared_ptr<IDevice>> EnumerateDevices() {
  struct xring_npu_session_cfg local_cfg{};
  struct xring_npu_dev_ops local_ops{};
  char local_dev_root[XRING_NPU_PATH_MAX]{};
  char local_sysfs_dir[XRING_NPU_PATH_MAX]{};
  const struct xring_npu_session_cfg* ptr = nullptr;

  pthread_mutex_lock(&g_dispatch_lock);
  if (g_has_custom_cfg) {
    local_cfg = g_custom_cfg;
    if (g_has_custom_ops) {
      local_ops = g_custom_ops;
      local_cfg.ops = &local_ops;
    }
    if (g_has_dev_root) {
      std::memcpy(local_dev_root, g_dev_root_buf, sizeof(local_dev_root));
      local_cfg.dev_root = local_dev_root;
    }
    if (g_has_sysfs_dir) {
      std::memcpy(local_sysfs_dir, g_sysfs_dir_buf, sizeof(local_sysfs_dir));
      local_cfg.sysfs_devfreq_dir = local_sysfs_dir;
    }
    ptr = &local_cfg;
  }
  pthread_mutex_unlock(&g_dispatch_lock);

  std::vector<std::shared_ptr<IDevice>> devs;
  auto d = XringNnrtDevice::Open(ptr);
  if (d) {
    devs.push_back(d);
  }
  return devs;
}

}  // namespace platform_dispatch

std::vector<std::shared_ptr<IDevice>> IDevice::Enumerate() {
  return platform_dispatch::EnumerateDevices();
}

}  // namespace platform
}  // namespace vx
}  // namespace tim
