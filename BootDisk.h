// SPDX-FileCopyrightText: The LineageOS Project
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <limits.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <string>

#include <android-base/stringprintf.h>

namespace android::vold {

inline bool MayScanDisk(dev_t device) {
    // /metadata is an early-mounted physical partition on the Android boot
    // disk. Resolve the mounted filesystem, not a by-name symlink which a
    // second disk with duplicate GPT labels could replace.
    struct stat metadata{};
    if (stat("/metadata", &metadata) != 0) return true;
    const auto blockPath = [](dev_t dev) {
        return android::base::StringPrintf("/sys/dev/block/%u:%u", major(dev), minor(dev));
    };
    char resolved[PATH_MAX];
    if (!realpath(blockPath(metadata.st_dev).c_str(), resolved)) return true;
    const std::string partition = resolved;
    if (access((partition + "/partition").c_str(), R_OK) != 0) return true;
    const std::string bootDisk = partition.substr(0, partition.rfind('/'));
    if (!realpath(blockPath(device).c_str(), resolved)) return false;
    return bootDisk != resolved;
}

}  // namespace android::vold
