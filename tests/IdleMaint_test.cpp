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

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

#include "IdleMaint.h"
#include "VolumeManager.h"
#include "model/VolumeBase.h"

namespace android {
namespace vold {

class IdleMaintTest : public testing::Test {};

TEST_F(IdleMaintTest, AddFromVolumeManager_LockSafety) {
    VolumeManager* vm = VolumeManager::Instance();
    ASSERT_NE(vm, nullptr);

    // By holding the lock, the call to the addFromVolumeManager is blocked.
    // This attempts to show the call being blocked, but can be flaky under load.
    // When it fails, both asserts trigger.
    std::atomic_bool lockObtained(false);
    std::atomic_bool waited(false);
    std::atomic_bool callReturned(false);
    bool t1CompletedAsExpected = false;
    bool t2CompletedAsExpected = false;
    std::thread t1([&]() {
        {
            std::lock_guard<std::mutex> lock(vm->getLock());
            lockObtained = true;
            lockObtained.notify_one();
            // This could be flaky under certain conditions.
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            waited.store(true);
            EXPECT_FALSE(callReturned);
        }
        callReturned.wait(false);
        t1CompletedAsExpected = true;
    });
    std::thread t2([&]() {
        lockObtained.wait(false);

        std::list<std::string> paths;
        internal::addFromVolumeManager(&paths, internal::PathTypes::kMountPoint);
        callReturned = true;
        callReturned.notify_one();

        EXPECT_TRUE(waited);
        t2CompletedAsExpected = true;
    });

    t1.join();
    t2.join();

    EXPECT_TRUE(t1CompletedAsExpected && t2CompletedAsExpected);
}

}  // namespace vold
}  // namespace android
