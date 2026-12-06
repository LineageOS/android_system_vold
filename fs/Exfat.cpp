/*
 * Copyright (C) 2018 The Android Open Source Project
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

#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/mount.h>
#include <unistd.h>

#include <android-base/file.h>
#include <android-base/logging.h>
#include <android-base/stringprintf.h>
#include <android-base/unique_fd.h>

#include <logwrap/logwrap.h>

#include "Exfat.h"
#include "Utils.h"

using android::base::StringPrintf;

namespace android {
namespace vold {
namespace exfat {

static const char* kMkfsPath = "/system/bin/mkfs.exfat";
static const char* kFsckPath = "/system/bin/fsck.exfat";

static constexpr off_t kVolumeFlagsOffset = 106;
static constexpr uint16_t kVolumeDirtyFlag = 0x0002;
static constexpr uint16_t kMediaFailureFlag = 0x0004;

bool IsSupported() {
    return access(kMkfsPath, X_OK) == 0 && access(kFsckPath, X_OK) == 0 &&
           IsFilesystemSupported("exfat");
}

static bool NeedsCheck(const std::string& source) {
    android::base::unique_fd fd(TEMP_FAILURE_RETRY(open(source.c_str(), O_RDONLY | O_CLOEXEC)));
    if (fd < 0) {
        PLOG(WARNING) << "Unable to open " << source << " to read volume flags";
        return true;
    }

    uint8_t boot_sector[512];
    if (!android::base::ReadFullyAtOffset(fd, boot_sector, sizeof(boot_sector), 0)) {
        PLOG(WARNING) << "Unable to read boot sector from " << source;
        return true;
    }

    if (memcmp(boot_sector + 3, "EXFAT   ", 8) != 0) {
        LOG(WARNING) << "No exFAT signature on " << source;
        return true;
    }

    uint16_t volume_flags =
            boot_sector[kVolumeFlagsOffset] | (boot_sector[kVolumeFlagsOffset + 1] << 8);
    return (volume_flags & (kVolumeDirtyFlag | kMediaFailureFlag)) != 0;
}

status_t Check(const std::string& source) {
    if (!NeedsCheck(source)) {
        LOG(INFO) << source << ": filesystem is clean; skipping check";
        return 0;
    }

    std::vector<std::string> cmd;
    cmd.push_back(kFsckPath);
    cmd.push_back("-y");
    cmd.push_back(source);

    int rc = ForkExecvpTimeout(cmd, GetUntrustedFsckTimeout(source), sFsckUntrustedContext);
    if (rc == 0) {
        LOG(INFO) << "Check OK";
        return 0;
    } else if (rc == 1) {
        LOG(INFO) << "Filesystem errors corrected";
        return 0;
    } else {
        LOG(ERROR) << "Check failed (code " << rc << ")";
        errno = EIO;
        return -1;
    }
}

status_t DoMount(const std::string& source, const std::string& target, int ownerUid, int ownerGid,
                 int permMask) {
    int mountFlags = MS_NODEV | MS_NOSUID | MS_DIRSYNC | MS_NOATIME | MS_NOEXEC;
    auto mountData = android::base::StringPrintf("uid=%d,gid=%d,fmask=%o,dmask=%o", ownerUid,
                                                 ownerGid, permMask, permMask);

    if (mount(source.c_str(), target.c_str(), "exfat", mountFlags, mountData.c_str()) == 0) {
        return 0;
    }

    PLOG(ERROR) << "Mount failed; attempting read-only";
    mountFlags |= MS_RDONLY;
    if (mount(source.c_str(), target.c_str(), "exfat", mountFlags, mountData.c_str()) == 0) {
        return 0;
    }

    return -1;
}

struct mount_args {
    const std::string& source;
    const std::string& target;
    int ownerUid;
    int ownerGid;
    int permMask;
};

int DoMountWrapper(void* args) {
    struct mount_args* m_args = (struct mount_args*)args;

    return DoMount(m_args->source, m_args->target, m_args->ownerUid, m_args->ownerGid,
                   m_args->permMask);
}

status_t Mount(const std::string& source, const std::string& target, int ownerUid, int ownerGid,
               int permMask) {
    struct mount_args args = {source, target, ownerUid, ownerGid, permMask};
    return ForkTimeout(DoMountWrapper, &args, kUntrustedMountSleepTime);
}

status_t Format(const std::string& source) {
    std::vector<std::string> cmd;
    cmd.push_back(kMkfsPath);
    cmd.push_back("-n");
    cmd.push_back("External");
    cmd.push_back(source);

    int rc = ForkExecvp(cmd);
    if (rc == 0) {
        LOG(INFO) << "Format OK";
        return 0;
    } else {
        LOG(ERROR) << "Format failed (code " << rc << ")";
        errno = EIO;
        return -1;
    }
    return 0;
}

}  // namespace exfat
}  // namespace vold
}  // namespace android
