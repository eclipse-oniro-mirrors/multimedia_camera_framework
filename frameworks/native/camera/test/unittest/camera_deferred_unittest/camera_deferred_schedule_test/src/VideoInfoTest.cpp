/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <memory>
#include <string>
#include <vector>

#include "gtest/gtest.h"
#include "dps_metadata_info.h"
#include "video_info.h"

using namespace testing::ext;

namespace OHOS {
namespace CameraStandard {
namespace DeferredProcessing {
class VideoInfoTest : public testing::Test {
protected:
    void SetUp() override
    {
        info_ = std::make_unique<VideoInfo>(std::vector<std::string>{"source.mp4"}, "", "");
    }

    void TearDown() override
    {
        info_.reset();
    }

    std::unique_ptr<VideoInfo> info_;
};

/**
 * @tc.name: VideoInfo_001
 * @tc.desc: Preserve a single cover in the new constructor.
 * @tc.type: FUNC
 */
HWTEST_F(VideoInfoTest, VideoInfo_001, TestSize.Level1)
{
    const std::vector<std::string> srcPaths = {"source.mp4"};
    const std::vector<std::string> srcImagePaths = {"cover.jpg"};
    info_ = std::make_unique<VideoInfo>(srcPaths, srcImagePaths, "", "");
    EXPECT_EQ(info_->GetSrcImagePaths(), srcImagePaths);
}

/**
 * @tc.name: VideoInfo_002
 * @tc.desc: Preserve ordered cover candidates.
 * @tc.type: FUNC
 */
HWTEST_F(VideoInfoTest, VideoInfo_002, TestSize.Level2)
{
    const std::vector<std::string> srcPaths = {"source.mp4"};
    const std::vector<std::string> srcImagePaths = {"cover.jpg", "second_cover.jpg"};
    info_ = std::make_unique<VideoInfo>(srcPaths, srcImagePaths, "", "");
    EXPECT_EQ(info_->GetSrcImagePaths(), srcImagePaths);
}

/**
 * @tc.name: VideoInfo_003
 * @tc.desc: The legacy single-video constructor has no cover paths.
 * @tc.type: FUNC
 */
HWTEST_F(VideoInfoTest, VideoInfo_003, TestSize.Level1)
{
    info_ = std::make_unique<VideoInfo>(std::string("source.mp4"), "", "");
    EXPECT_EQ(info_->GetSrcPath(), "source.mp4");
    EXPECT_TRUE(info_->GetSrcImagePaths().empty());
}

/**
 * @tc.name: VideoInfo_004
 * @tc.desc: The legacy video array preserves candidate paths without a cover.
 * @tc.type: FUNC
 */
HWTEST_F(VideoInfoTest, VideoInfo_004, TestSize.Level1)
{
    const std::vector<std::string> srcPaths = {"edited.mp4", "source.mp4"};
    info_ = std::make_unique<VideoInfo>(srcPaths, "", "");
    EXPECT_EQ(info_->GetSrcPaths(), srcPaths);
    EXPECT_EQ(info_->GetSrcPath(), "edited.mp4");
    EXPECT_TRUE(info_->GetSrcImagePaths().empty());
}

/**
 * @tc.name: VideoInfo_005
 * @tc.desc: The legacy movie path keeps its original meaning without cover paths.
 * @tc.type: FUNC
 */
HWTEST_F(VideoInfoTest, VideoInfo_005, TestSize.Level1)
{
    const std::vector<std::string> srcPaths = {"source.mp4"};
    info_ = std::make_unique<VideoInfo>(srcPaths, "", "", "movie.mp4");
    EXPECT_EQ(info_->GetMoviePath(), "movie.mp4");
    EXPECT_EQ(info_->GetSrcPaths(), srcPaths);
    EXPECT_TRUE(info_->GetSrcImagePaths().empty());
}

/**
 * @tc.name: VideoInfo_006
 * @tc.desc: A cover never becomes a video candidate when the video array is empty.
 * @tc.type: FUNC
 */
HWTEST_F(VideoInfoTest, VideoInfo_006, TestSize.Level2)
{
    const std::vector<std::string> srcPaths;
    const std::vector<std::string> srcImagePaths = {"cover.jpg"};
    info_ = std::make_unique<VideoInfo>(srcPaths, srcImagePaths, "", "");
    EXPECT_TRUE(info_->GetSrcPaths().empty());
    EXPECT_TRUE(info_->GetSrcPath().empty());
    EXPECT_EQ(info_->GetSrcImagePaths(), srcImagePaths);
}

/**
 * @tc.name: VideoInfo_007
 * @tc.desc: Video and cover arrays are copied independently without changing temporary paths.
 * @tc.type: FUNC
 */
HWTEST_F(VideoInfoTest, VideoInfo_007, TestSize.Level2)
{
    std::vector<std::string> srcPaths = {"edited.mp4", "source.mp4"};
    std::vector<std::string> srcImagePaths = {"cover.jpg"};
    info_ = std::make_unique<VideoInfo>(srcPaths, srcImagePaths, "", "");
    srcImagePaths.front() = "changed_cover.jpg";
    srcPaths.clear();
    srcImagePaths.clear();
    EXPECT_EQ(info_->GetSrcPath(), "edited.mp4");
    EXPECT_EQ(info_->GetSrcPaths(), (std::vector<std::string>{"edited.mp4", "source.mp4"}));
    EXPECT_EQ(info_->GetSrcImagePaths(), std::vector<std::string>{"cover.jpg"});
    EXPECT_TRUE(info_->GetTemp1Path().empty());
    EXPECT_TRUE(info_->GetTemp2Path().empty());
    EXPECT_TRUE(info_->GetMoviePath().empty());
}

/**
 * @tc.name: GetSupportLuminanceTransfer_001
 * @tc.desc: All legacy constructors default to unsupported, including an internal cover-only constructor.
 * @tc.type: FUNC
 * @tc.require: SR20260821251445
 */
HWTEST_F(VideoInfoTest, GetSupportLuminanceTransfer_001, TestSize.Level1)
{
    EXPECT_EQ(info_->GetSupportLuminanceTransfer(), 0);
    info_ = std::make_unique<VideoInfo>(std::string("source.mp4"), "", "", "movie.mp4");
    EXPECT_EQ(info_->GetSupportLuminanceTransfer(), 0);
    info_ = std::make_unique<VideoInfo>(std::vector<std::string>{"source.mp4"},
        std::vector<std::string>{"cover.jpg"}, "", "");
    EXPECT_EQ(info_->GetSupportLuminanceTransfer(), 0);
}

/**
 * @tc.name: GetSupportLuminanceTransfer_002
 * @tc.desc: Copy supported int32 metadata and paths into VideoInfo independently of the caller.
 * @tc.type: FUNC
 * @tc.require: SR20260821251445
 */
HWTEST_F(VideoInfoTest, GetSupportLuminanceTransfer_002, TestSize.Level1)
{
    DpsMetadata metadata;
    ASSERT_EQ(metadata.Set(SUPPORT_LUMINANCE_TRANSFER, static_cast<int32_t>(1)), DPS_METADATA_OK);
    std::vector<std::string> videos {"source.mp4"};
    std::vector<std::string> covers {"cover.jpg"};
    info_ = std::make_unique<VideoInfo>(videos, covers, "", "", metadata);
    ASSERT_EQ(metadata.Set(SUPPORT_LUMINANCE_TRANSFER, static_cast<int32_t>(0)), DPS_METADATA_OK);
    videos.clear();
    covers.clear();
    EXPECT_EQ(info_->GetSupportLuminanceTransfer(), 1);
    EXPECT_EQ(info_->GetSrcPaths(), std::vector<std::string>{"source.mp4"});
    EXPECT_EQ(info_->GetSrcImagePaths(), std::vector<std::string>{"cover.jpg"});
    EXPECT_TRUE(info_->GetMoviePath().empty());
}

/**
 * @tc.name: GetSupportLuminanceTransfer_003
 * @tc.desc: Preserve every successfully read int32 value.
 * @tc.type: FUNC
 * @tc.require: SR20260821251445
 */
HWTEST_F(VideoInfoTest, GetSupportLuminanceTransfer_003, TestSize.Level2)
{
    for (int32_t support : {0, -1, 2, INT32_MAX, INT32_MIN}) {
        DpsMetadata metadata;
        ASSERT_EQ(metadata.Set(SUPPORT_LUMINANCE_TRANSFER, support), DPS_METADATA_OK);
        info_ = std::make_unique<VideoInfo>(std::vector<std::string>{"source.mp4"},
            std::vector<std::string>{"cover.jpg"}, "", "", metadata);
        EXPECT_EQ(info_->GetSupportLuminanceTransfer(), support);
    }
}

/**
 * @tc.name: GetSupportLuminanceTransfer_004
 * @tc.desc: Missing metadata and all non-int32 value types do not enable capability.
 * @tc.type: FUNC
 * @tc.require: SR20260821251445
 */
HWTEST_F(VideoInfoTest, GetSupportLuminanceTransfer_004, TestSize.Level2)
{
    const std::vector<std::string> videos {"source.mp4"};
    const std::vector<std::string> covers {"cover.jpg"};
    DpsMetadata missing;
    info_ = std::make_unique<VideoInfo>(videos, covers, "", "", missing);
    EXPECT_EQ(info_->GetSupportLuminanceTransfer(), 0);
    DpsMetadata wide;
    ASSERT_EQ(wide.Set(SUPPORT_LUMINANCE_TRANSFER, static_cast<int64_t>(1)), DPS_METADATA_OK);
    info_ = std::make_unique<VideoInfo>(videos, covers, "", "", wide);
    EXPECT_EQ(info_->GetSupportLuminanceTransfer(), 0);
    DpsMetadata unsignedValue;
    ASSERT_EQ(unsignedValue.Set(SUPPORT_LUMINANCE_TRANSFER, static_cast<uint32_t>(1)), DPS_METADATA_OK);
    info_ = std::make_unique<VideoInfo>(videos, covers, "", "", unsignedValue);
    EXPECT_EQ(info_->GetSupportLuminanceTransfer(), 0);
    DpsMetadata floating;
    ASSERT_EQ(floating.Set(SUPPORT_LUMINANCE_TRANSFER, 1.0), DPS_METADATA_OK);
    info_ = std::make_unique<VideoInfo>(videos, covers, "", "", floating);
    EXPECT_EQ(info_->GetSupportLuminanceTransfer(), 0);
    DpsMetadata stringValue;
    ASSERT_EQ(stringValue.Set(SUPPORT_LUMINANCE_TRANSFER, std::string("1")), DPS_METADATA_OK);
    info_ = std::make_unique<VideoInfo>(videos, covers, "", "", stringValue);
    EXPECT_EQ(info_->GetSupportLuminanceTransfer(), 0);
}
}
}
}
