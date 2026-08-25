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

#include <list>
#include <memory>
#include <string>
#include <vector>

#include <sys/sysmacros.h>

#include "VolumeManager.h"
#include "model/Disk.h"
#include "model/PublicVolume.h"
#include "model/VolumeBase.h"
#include "sehandle.h"

struct selabel_handle* sehandle = nullptr;

namespace android {
namespace vold {

class VolumeManagerTest : public testing::Test {
  protected:
    VolumeManager* mVolumeManager;

    void SetUp() override {
        sehandle = selinux_android_file_context_handle();
        ASSERT_NE(sehandle, nullptr);
        selinux_android_set_sehandle(sehandle);

        mVolumeManager = VolumeManager::Instance();
        ASSERT_NE(mVolumeManager, nullptr);
        cleanup();
    }

    void TearDown() override {
        cleanup();
        if (sehandle) {
            selabel_close(sehandle);
            sehandle = nullptr;
        }
    }

    void cleanup() {
        mVolumeManager->mDisks.clear();
        mVolumeManager->mPendingDisks.clear();
        mVolumeManager->mInternalEmulatedVolumes.clear();
        mVolumeManager->mObbVolumes.clear();
        mVolumeManager->mAddedUsers.clear();
        mVolumeManager->mSharedStorageUser.clear();
        mVolumeManager->mStartedUsers.clear();
    }

    void addDisk(const std::shared_ptr<Disk>& disk) { mVolumeManager->mDisks.push_back(disk); }

    void addVolumeToDisk(const std::shared_ptr<Disk>& disk,
                         const std::shared_ptr<VolumeBase>& vol) {
        disk->mVolumes.push_back(vol);
    }

    void setVolumeState(const std::shared_ptr<VolumeBase>& vol, VolumeBase::State state) {
        vol->setState(state);
    }

    void forSharedPublicVolumes(userid_t userId, const std::function<void(PublicVolume*)>& fn) {
        mVolumeManager->forSharedPublicVolumes(userId, fn);
    }

    std::shared_ptr<PublicVolume> createPublicVolume(dev_t dev, userid_t mountUserId,
                                                     int mountFlags, VolumeBase::State state) {
        auto vol = std::make_shared<PublicVolume>(dev);
        vol->setMountUserId(mountUserId);
        vol->setMountFlags(mountFlags);
        setVolumeState(vol, state);
        return vol;
    }

    std::shared_ptr<Disk> createDisk(const std::string& name, dev_t dev) {
        return std::make_shared<Disk>("test/" + name, dev, name, Disk::Flags::kSd);
    }
};

TEST_F(VolumeManagerTest, ForSharedPublicVolumes_NoSharedStorageUser) {
    constexpr userid_t kUserId = 10;
    // User 10 is added without a shared storage parent user.
    mVolumeManager->onUserAdded(kUserId, 0, USER_UNKNOWN);

    auto disk = createDisk("disk1", makedev(179, 0));
    auto vol = createPublicVolume(makedev(179, 1), 0, VolumeBase::MountFlags::kVisibleForWrite,
                                  VolumeBase::State::kMounted);
    addVolumeToDisk(disk, vol);
    addDisk(disk);

    bool callbackCalled = false;
    forSharedPublicVolumes(kUserId, [&](PublicVolume* /*pvol*/) { callbackCalled = true; });

    EXPECT_FALSE(callbackCalled);
}

TEST_F(VolumeManagerTest, ForSharedPublicVolumes_SharedStorageUser_Success) {
    constexpr userid_t kCloneUserId = 10;
    constexpr userid_t kParentUserId = 0;
    // Clone user 10 shares storage with parent user 0.
    mVolumeManager->onUserAdded(kCloneUserId, 0, kParentUserId);

    auto disk = createDisk("disk1", makedev(179, 0));
    auto vol = createPublicVolume(makedev(179, 1), kParentUserId,
                                  VolumeBase::MountFlags::kVisibleForWrite,
                                  VolumeBase::State::kMounted);
    addVolumeToDisk(disk, vol);
    addDisk(disk);

    std::vector<PublicVolume*> visitedVolumes;
    forSharedPublicVolumes(kCloneUserId,
                           [&](PublicVolume* pvol) { visitedVolumes.push_back(pvol); });

    ASSERT_EQ(visitedVolumes.size(), 1u);
    EXPECT_EQ(visitedVolumes[0], vol.get());
}

TEST_F(VolumeManagerTest, ForSharedPublicVolumes_SkipUnmounted) {
    constexpr userid_t kCloneUserId = 10;
    constexpr userid_t kParentUserId = 0;
    mVolumeManager->onUserAdded(kCloneUserId, 0, kParentUserId);

    auto disk = createDisk("disk1", makedev(179, 0));
    auto volUnmounted = createPublicVolume(makedev(179, 1), kParentUserId,
                                           VolumeBase::MountFlags::kVisibleForWrite,
                                           VolumeBase::State::kUnmounted);
    auto volChecking = createPublicVolume(makedev(179, 2), kParentUserId,
                                          VolumeBase::MountFlags::kVisibleForWrite,
                                          VolumeBase::State::kChecking);
    auto volEjecting = createPublicVolume(makedev(179, 3), kParentUserId,
                                          VolumeBase::MountFlags::kVisibleForWrite,
                                          VolumeBase::State::kEjecting);
    addVolumeToDisk(disk, volUnmounted);
    addVolumeToDisk(disk, volChecking);
    addVolumeToDisk(disk, volEjecting);
    addDisk(disk);

    bool callbackCalled = false;
    forSharedPublicVolumes(kCloneUserId, [&](PublicVolume* /*pvol*/) { callbackCalled = true; });

    EXPECT_FALSE(callbackCalled);
}

TEST_F(VolumeManagerTest, ForSharedPublicVolumes_SkipInvisible) {
    constexpr userid_t kCloneUserId = 10;
    constexpr userid_t kParentUserId = 0;
    mVolumeManager->onUserAdded(kCloneUserId, 0, kParentUserId);

    auto disk = createDisk("disk1", makedev(179, 0));
    // Mount flags 0 means isVisible() is false.
    auto volInvisible =
            createPublicVolume(makedev(179, 1), kParentUserId, 0, VolumeBase::State::kMounted);
    addVolumeToDisk(disk, volInvisible);
    addDisk(disk);

    bool callbackCalled = false;
    forSharedPublicVolumes(kCloneUserId, [&](PublicVolume* /*pvol*/) { callbackCalled = true; });

    EXPECT_FALSE(callbackCalled);
}

TEST_F(VolumeManagerTest, ForSharedPublicVolumes_SkipVolumeOwnedByCallerUser) {
    constexpr userid_t kCloneUserId = 10;
    constexpr userid_t kParentUserId = 0;
    mVolumeManager->onUserAdded(kCloneUserId, 0, kParentUserId);

    auto disk = createDisk("disk1", makedev(179, 0));
    // Volume is owned by the clone user itself (mountUserId == userId).
    auto volOwner = createPublicVolume(makedev(179, 1), kCloneUserId,
                                       VolumeBase::MountFlags::kVisibleForWrite,
                                       VolumeBase::State::kMounted);
    addVolumeToDisk(disk, volOwner);
    addDisk(disk);

    bool callbackCalled = false;
    forSharedPublicVolumes(kCloneUserId, [&](PublicVolume* /*pvol*/) { callbackCalled = true; });

    EXPECT_FALSE(callbackCalled);
}

TEST_F(VolumeManagerTest, ForSharedPublicVolumes_SkipVolumeOwnedByDifferentUser) {
    constexpr userid_t kCloneUserId = 10;
    constexpr userid_t kParentUserId = 0;
    constexpr userid_t kOtherUserId = 11;
    mVolumeManager->onUserAdded(kCloneUserId, 0, kParentUserId);

    auto disk = createDisk("disk1", makedev(179, 0));
    // Volume is owned by a different user (not sharedStorageUserId).
    auto volOther = createPublicVolume(makedev(179, 1), kOtherUserId,
                                       VolumeBase::MountFlags::kVisibleForWrite,
                                       VolumeBase::State::kMounted);
    addVolumeToDisk(disk, volOther);
    addDisk(disk);

    bool callbackCalled = false;
    forSharedPublicVolumes(kCloneUserId, [&](PublicVolume* /*pvol*/) { callbackCalled = true; });

    EXPECT_FALSE(callbackCalled);
}

TEST_F(VolumeManagerTest, ForSharedPublicVolumes_MultipleVolumes_FiltersCorrectly) {
    constexpr userid_t kCloneUserId = 10;
    constexpr userid_t kParentUserId = 0;
    constexpr userid_t kOtherUserId = 11;
    mVolumeManager->onUserAdded(kCloneUserId, 0, kParentUserId);

    auto disk1 = createDisk("disk1", makedev(179, 0));
    auto disk2 = createDisk("disk2", makedev(179, 16));

    // Matching volume 1 (visible for write)
    auto volMatch1 = createPublicVolume(makedev(179, 1), kParentUserId,
                                        VolumeBase::MountFlags::kVisibleForWrite,
                                        VolumeBase::State::kMounted);
    // Unmounted volume (skipped)
    auto volUnmounted = createPublicVolume(makedev(179, 2), kParentUserId,
                                           VolumeBase::MountFlags::kVisibleForWrite,
                                           VolumeBase::State::kUnmounted);
    // Invisible volume (skipped)
    auto volInvisible =
            createPublicVolume(makedev(179, 3), kParentUserId, 0, VolumeBase::State::kMounted);
    addVolumeToDisk(disk1, volMatch1);
    addVolumeToDisk(disk1, volUnmounted);
    addVolumeToDisk(disk1, volInvisible);

    // Caller-owned volume (skipped)
    auto volCallerOwned = createPublicVolume(makedev(179, 17), kCloneUserId,
                                             VolumeBase::MountFlags::kVisibleForWrite,
                                             VolumeBase::State::kMounted);
    // Other-user-owned volume (skipped)
    auto volOtherUser = createPublicVolume(makedev(179, 18), kOtherUserId,
                                           VolumeBase::MountFlags::kVisibleForWrite,
                                           VolumeBase::State::kMounted);
    // Matching volume 2 (visible for read)
    auto volMatch2 = createPublicVolume(makedev(179, 19), kParentUserId,
                                        VolumeBase::MountFlags::kVisibleForRead,
                                        VolumeBase::State::kMounted);
    addVolumeToDisk(disk2, volCallerOwned);
    addVolumeToDisk(disk2, volOtherUser);
    addVolumeToDisk(disk2, volMatch2);

    addDisk(disk1);
    addDisk(disk2);

    std::vector<PublicVolume*> visitedVolumes;
    forSharedPublicVolumes(kCloneUserId,
                           [&](PublicVolume* pvol) { visitedVolumes.push_back(pvol); });

    ASSERT_EQ(visitedVolumes.size(), 2u);
    EXPECT_EQ(visitedVolumes[0], volMatch1.get());
    EXPECT_EQ(visitedVolumes[1], volMatch2.get());
}

TEST_F(VolumeManagerTest, ForSharedPublicVolumes_UserRemoved_CleansUp) {
    constexpr userid_t kCloneUserId = 10;
    constexpr userid_t kParentUserId = 0;
    mVolumeManager->onUserAdded(kCloneUserId, 0, kParentUserId);

    auto disk = createDisk("disk1", makedev(179, 0));
    auto vol = createPublicVolume(makedev(179, 1), kParentUserId,
                                  VolumeBase::MountFlags::kVisibleForWrite,
                                  VolumeBase::State::kMounted);
    addVolumeToDisk(disk, vol);
    addDisk(disk);

    // Remove user
    mVolumeManager->onUserRemoved(kCloneUserId);

    bool callbackCalled = false;
    forSharedPublicVolumes(kCloneUserId, [&](PublicVolume* /*pvol*/) { callbackCalled = true; });

    EXPECT_FALSE(callbackCalled);
}

}  // namespace vold
}  // namespace android
