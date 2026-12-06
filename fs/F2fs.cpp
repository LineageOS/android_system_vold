/*
 * Copyright (C) 2015 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "F2fs.h"
#include "Utils.h"
#include "VoldUtil.h"

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/properties.h>
#include <android-base/stringprintf.h>
#include <errno.h>
#include <fcntl.h>
#include <fscrypt/fscrypt.h>
#include <fstab/fstab.h>
#include <linux/f2fs.h>
#include <logwrap/logwrap.h>
#include <meminfo/kernel_page_size.h>
#include <private/android_filesystem_config.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>
#include <filesystem>
#include <string>
#include <vector>

#ifndef F2FS_IOCTL_MAGIC
#define F2FS_IOCTL_MAGIC 0xf5
#endif

#ifndef F2FS_IOC_RESERVE_DEV_ALIAS
#define F2FS_IOC_RESERVE_DEV_ALIAS _IO(F2FS_IOCTL_MAGIC, 28)
#endif
#ifndef F2FS_IOC_RELEASE_DEV_ALIAS
#define F2FS_IOC_RELEASE_DEV_ALIAS _IO(F2FS_IOCTL_MAGIC, 29)
#endif
#ifndef F2FS_IOC_GET_DEV_ALIAS_STATUS
#define F2FS_IOC_GET_DEV_ALIAS_STATUS _IOR(F2FS_IOCTL_MAGIC, 30, __u32)
#endif

#ifndef F2FS_DEV_ALIAS_STATUS_RELEASED
#define F2FS_DEV_ALIAS_STATUS_RELEASED 0
#endif
#ifndef F2FS_DEV_ALIAS_STATUS_RESERVED
#define F2FS_DEV_ALIAS_STATUS_RESERVED 1
#endif

using android::base::StringPrintf;

namespace android {
namespace vold {
namespace f2fs {

static const char* kMkfsPath = "/system/bin/make_f2fs";
static const char* kFsckPath = "/system/bin/fsck.f2fs";

bool IsSupported() {
    return access(kMkfsPath, X_OK) == 0 && access(kFsckPath, X_OK) == 0 &&
           IsFilesystemSupported("f2fs");
}

status_t Check(const std::string& source, bool trusted) {
    std::vector<std::string> cmd;
    cmd.push_back(kFsckPath);
    cmd.push_back("-a");
    cmd.push_back(source);

    return ForkExecvp(cmd, nullptr, trusted ? sFsckContext : sFsckUntrustedContext);
}

status_t Mount(const std::string& source, const std::string& target,
        const std::string& opts /* = "" */, bool trusted, bool portable) {
    std::string data(opts);

    if (portable) {
        if (!data.empty()) {
            data += ",";
        }
        data += "context=u:object_r:sdcard_posix:s0";
    }

    const char* c_source = source.c_str();
    const char* c_target = target.c_str();
    const char* c_data = data.c_str();

    unsigned long flags = MS_NOATIME | MS_NODEV | MS_NOSUID;

    // Only use MS_DIRSYNC if we're not mounting adopted storage
    if (!trusted) {
        flags |= MS_DIRSYNC;
    }

    int res = mount(c_source, c_target, "f2fs", flags, c_data);
    if (portable && res == 0) {
        chown(c_target, AID_MEDIA_RW, AID_MEDIA_RW);
        chmod(c_target, 0775);
    }

    if (res != 0) {
        PLOG(ERROR) << "Failed to mount " << source;
        if (errno == EROFS) {
            res = mount(c_source, c_target, "f2fs", flags | MS_RDONLY, c_data);
            if (res != 0) {
                PLOG(ERROR) << "Failed to mount read-only " << source;
            }
        }
    }

    return res;
}

status_t Format(const std::string& source, bool is_zoned,
                const std::vector<std::string>& user_devices,
                const std::vector<bool>& device_aliased, int64_t length) {
    std::vector<std::string> cmd;
    /* '-g android' parameter passed here which defaults the sector size to 4096 */
    static constexpr int kSectorSize = 4096;
    cmd.emplace_back(kMkfsPath);

    cmd.emplace_back("-f");
    cmd.emplace_back("-d1");

    cmd.emplace_back("-g");
    cmd.emplace_back("android");

    if (android::base::GetBoolProperty("vold.has_compress", false)) {
        cmd.emplace_back("-O");
        cmd.emplace_back("compression");
        cmd.emplace_back("-O");
        cmd.emplace_back("extra_attr");
    }

    if (android::base::GetBoolProperty("external_storage.packedssa.enabled", false)) {
        cmd.emplace_back("-O");
        cmd.emplace_back("packed_ssa");
    }

    const bool needs_casefold =
            android::base::GetBoolProperty("external_storage.casefold.enabled", false);
    if (needs_casefold) {
        cmd.emplace_back("-O");
        cmd.emplace_back("casefold");
        cmd.emplace_back("-C");
        cmd.emplace_back("utf8");
    }
    if (is_zoned) {
        cmd.emplace_back("-m");
    }
    for (size_t i = 0; i < user_devices.size(); i++) {
        std::string device_name = user_devices[i];

        cmd.emplace_back("-c");
        if (device_aliased[i]) {
            std::filesystem::path path = device_name;
            device_name += "@" + path.filename().string();
        }
        cmd.emplace_back(device_name);
    }

    // Set block size to kernel_page_size() instead of getpagesize()
    //
    // On x86_64 based 16kb page size targets, the page size in userspace is simulated
    // to 16kb but the underlying filesystem block size would remain the same as the
    // underlying kernel page size. On all other targets the kernel page size is the
    // same as the userspace page size.
    cmd.emplace_back("-b");
    cmd.emplace_back(std::to_string(::android::meminfo::kernel_page_size()));

    cmd.emplace_back(source.c_str());

    if (length) {
        cmd.emplace_back(std::to_string(length / kSectorSize));
    }

    std::vector<char const*> cmd_cstrs;
    for (auto& arg : cmd) {
        cmd_cstrs.emplace_back(arg.c_str());
    }
    return logwrap_fork_execvp(cmd_cstrs.size(), cmd_cstrs.data(), nullptr, false, LOG_KLOG, false,
                               nullptr);
}

static status_t findDeviceAliasingFile(const std::string& targetFilePath,
                                       std::string* out_filename) {
    std::string target = android::base::Basename(targetFilePath);

    auto dataEntry = android::fs_mgr::GetEntryForMountPoint(&fstab_default, DATA_MNT_POINT);
    if (!dataEntry) {
        LOG(ERROR) << DATA_MNT_POINT << " is not mounted or not found in fstab";
        return -ENOENT;
    }

    if (dataEntry->fs_type != "f2fs") {
        LOG(ERROR) << "Only F2FS supports device aliasing";
        return -ENOTSUP;
    }

    for (size_t i = 0; i < dataEntry->user_devices.size(); ++i) {
        if (dataEntry->device_aliased[i]) {
            std::string deviceName = android::base::Basename(dataEntry->user_devices[i]);
            if (target == deviceName) {
                if (out_filename) {
                    *out_filename = std::string(DATA_MNT_POINT) + "/" + target;
                }
                return android::OK;
            }
        }
    }

    LOG(ERROR) << target << " is not a device aliasing file";
    return -EINVAL;
}

status_t ControlAliasingSpace(const std::string& target_file_path, bool allocate) {
    std::string filename;
    status_t res = findDeviceAliasingFile(target_file_path, &filename);
    if (res != android::OK) {
        return res;
    }

    android::base::unique_fd fd(open(filename.c_str(), O_RDWR | O_CLOEXEC));
    if (fd.get() < 0) {
        PLOG(ERROR) << "Failed to open " << filename;
        return -errno;
    }

    if (allocate) {
        // Reserve Partition (In-service to Aliased)
        if (ioctl(fd.get(), F2FS_IOC_RESERVE_DEV_ALIAS) < 0) {
            if (errno == ENOTTY || errno == EOPNOTSUPP) {
                LOG(ERROR) << "Reserve space for aliasing not supported on this kernel";
                return -EOPNOTSUPP;
            }
            PLOG(ERROR) << "Failed to reserve device aliasing space for " << filename;
            return -errno;
        }
    } else {
        // Release Partition (Aliased to In-service)
        if (ioctl(fd.get(), F2FS_IOC_RELEASE_DEV_ALIAS) == 0) {
            return android::OK;
        }
        if (errno == ENOTTY || errno == EOPNOTSUPP) {
            // Legacy kernel fallback: delete the aliasing file to reclaim space
            fd.reset();
            if (unlink(filename.c_str())) {
                PLOG(ERROR) << "Failed to remove file: " << filename;
                return -errno;
            }
            return android::OK;
        }
        PLOG(ERROR) << "Failed to release device aliasing space via ioctl for " << filename;
        return -errno;
    }

    return android::OK;
}

status_t GetAliasingState(const std::string& target_file_path, int32_t* out_state) {
    if (!out_state) {
        return -EINVAL;
    }

    std::string filename;
    status_t res = findDeviceAliasingFile(target_file_path, &filename);
    if (res != android::OK) {
        return res;
    }

    android::base::unique_fd fd(open(filename.c_str(), O_RDONLY | O_CLOEXEC));
    if (fd.get() < 0) {
        if (errno == ENOENT) {
            // If the file was unlinked on a legacy kernel, space is considered released
            *out_state = F2FS_DEV_ALIAS_STATUS_RELEASED;
            return android::OK;
        }
        PLOG(ERROR) << "Failed to open " << filename;
        return -errno;
    }

    uint32_t state = 0;
    if (ioctl(fd.get(), F2FS_IOC_GET_DEV_ALIAS_STATUS, &state) < 0) {
        if (errno == ENOTTY || errno == EOPNOTSUPP) {
            // If status ioctl is not supported but the file exists on legacy kernel, it is reserved
            *out_state = F2FS_DEV_ALIAS_STATUS_RESERVED;
            return android::OK;
        }
        PLOG(ERROR) << "Failed to get device alias status for " << filename;
        return -errno;
    }

    *out_state = state;
    return android::OK;
}

}  // namespace f2fs
}  // namespace vold
}  // namespace android
