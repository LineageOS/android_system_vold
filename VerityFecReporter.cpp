/*
 * Copyright (C) 2026 The Android Open Source Project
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

#include "VerityFecReporter.h"
#include <android-base/logging.h>
#include <android-base/properties.h>
#include <android-base/strings.h>
#include <libdm/dm.h>
#include <statslog_vold.h>
#include <cinttypes>
#include <thread>

namespace android {
namespace vold {

// Helper to map physical partition strings to proto Enums
static int getPartitionEnum(std::string name) {
    if (android::base::EndsWith(name, "_a") || android::base::EndsWith(name, "_b")) {
        name.resize(name.length() - 2);
    }
    if (name == "system")
        return android::vold::stats::DM_VERITY_FEC_REPORTED__PARTITION_NAME__PARTITION_NAME_SYSTEM;
    if (name == "vendor")
        return android::vold::stats::DM_VERITY_FEC_REPORTED__PARTITION_NAME__PARTITION_NAME_VENDOR;
    if (name == "product")
        return android::vold::stats::DM_VERITY_FEC_REPORTED__PARTITION_NAME__PARTITION_NAME_PRODUCT;
    if (name == "system_ext")
        return android::vold::stats::
                DM_VERITY_FEC_REPORTED__PARTITION_NAME__PARTITION_NAME_SYSTEM_EXT;
    if (name == "system_dlkm")
        return android::vold::stats::
                DM_VERITY_FEC_REPORTED__PARTITION_NAME__PARTITION_NAME_SYSTEM_DLKM;
    if (name == "vendor_dlkm")
        return android::vold::stats::
                DM_VERITY_FEC_REPORTED__PARTITION_NAME__PARTITION_NAME_VENDOR_DLKM;
    return android::vold::stats::DM_VERITY_FEC_REPORTED__PARTITION_NAME__PARTITION_NAME_OTHER;
}

static void DoReportVerityFecStats() {
    android::dm::DeviceMapper& dm = android::dm::DeviceMapper::Instance();
    std::vector<android::dm::DeviceMapper::DmBlockDevice> dm_devices;

    if (!dm.GetAvailableDevices(&dm_devices)) {
        LOG(ERROR) << "Failed to get available dm devices for VerityFecReporter";
        return;
    }

    for (const auto& device : dm_devices) {
        std::vector<android::dm::DeviceMapper::TargetInfo> targets;

        std::string partition_name = device.name();
        size_t suffix_pos = partition_name.rfind("-verity");
        if (suffix_pos != std::string::npos && suffix_pos == partition_name.length() - 7) {
            partition_name = partition_name.substr(0, suffix_pos);
        }

        if (!dm.GetTableStatus(device.name(), &targets)) {
            LOG(ERROR) << "Failed to GetTableStatus for dm device: " << device.name();
            continue;
        }

        for (const auto& target : targets) {
            if (android::dm::DeviceMapper::GetTargetType(target.spec) != "verity") {
                continue;
            }

            const auto& status_string = target.data;
            android::dm::DmVerityStatusInfo parsed_status;

            if (!android::dm::DmTargetVerity::ParseStatusInfo(status_string, &parsed_status)) {
                continue;
            }

            int verity_status = android::vold::stats::
                    DM_VERITY_FEC_REPORTED__VERITY_STATUS__VERITY_STATUS_UNSPECIFIED;
            if (parsed_status.is_valid) {
                verity_status = android::vold::stats::
                        DM_VERITY_FEC_REPORTED__VERITY_STATUS__VERITY_STATUS_VALID;
            } else {
                verity_status = android::vold::stats::
                        DM_VERITY_FEC_REPORTED__VERITY_STATUS__VERITY_STATUS_CORRUPTED;
            }

            int partitionEnum = getPartitionEnum(partition_name);
            if (partitionEnum ==
                android::vold::stats::
                        DM_VERITY_FEC_REPORTED__PARTITION_NAME__PARTITION_NAME_OTHER) {
                continue;
            }

            android::vold::stats::stats_write(
                    android::vold::stats::DM_VERITY_FEC_REPORTED, partitionEnum, verity_status,
                    parsed_status.corrected_blocks, parsed_status.fec_enabled);
        }
    }
}

void ReportVerityFecStats() {
    std::thread(DoReportVerityFecStats).detach();
}

}  // namespace vold
}  // namespace android
