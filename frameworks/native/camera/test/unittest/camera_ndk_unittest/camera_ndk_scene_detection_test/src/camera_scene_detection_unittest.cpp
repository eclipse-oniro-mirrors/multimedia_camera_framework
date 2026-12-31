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

#include "camera_scene_detection_unittest.h"
#include "scene_detection_impl.h"
#include "test_token.h"
using namespace testing::ext;

namespace OHOS {
namespace CameraStandard {

namespace {
const OH_Camera_SceneFeatureType INVALID_FEATURE_TYPE = static_cast<OH_Camera_SceneFeatureType>(-1);

void SceneFeatureDetectionCb(void* context, OH_Camera_SceneFeatureDetectionResult* detectionResult)
{
    (void)context;
    (void)detectionResult;
}

Camera_ErrorCode PrepareSession(CameraNdkCommon& common, Camera_CaptureSession** captureSession,
    Camera_Input** cameraInput)
{
    Camera_ErrorCode ret = OH_CameraManager_CreateCaptureSession(common.cameraManager, captureSession);
    if (ret != CAMERA_OK || *captureSession == nullptr) {
        return ret == CAMERA_OK ? CAMERA_INVALID_ARGUMENT : ret;
    }
    ret = OH_CaptureSession_SetSessionMode(*captureSession, NORMAL_PHOTO);
    if (ret != CAMERA_OK) {
        return ret;
    }
    ret = OH_CameraManager_CreateCameraInput(common.cameraManager, common.cameraDevice, cameraInput);
    if (ret != CAMERA_OK || *cameraInput == nullptr) {
        return ret == CAMERA_OK ? CAMERA_INVALID_ARGUMENT : ret;
    }
    ret = CameraNdkCommon::DisMdmOpenCheck(*cameraInput);
    if (ret != CAMERA_OK) {
        return ret;
    }
    ret = OH_CameraInput_Open(*cameraInput);
    if (ret != CAMERA_OK) {
        return ret;
    }
    ret = OH_CaptureSession_BeginConfig(*captureSession);
    if (ret != CAMERA_OK) {
        return ret;
    }
    return OH_CaptureSession_AddInput(*captureSession, *cameraInput);
}

Camera_ErrorCode CommitSession(CameraNdkCommon& common, Camera_CaptureSession* captureSession,
    Camera_PreviewOutput** previewOutput)
{
    *previewOutput = common.CreatePreviewOutput();
    if (*previewOutput == nullptr) {
        return CAMERA_INVALID_ARGUMENT;
    }
    Camera_ErrorCode ret = OH_CaptureSession_AddPreviewOutput(captureSession, *previewOutput);
    if (ret != CAMERA_OK) {
        return ret;
    }
    return OH_CaptureSession_CommitConfig(captureSession);
}

Camera_ErrorCode ReleaseSession(Camera_CaptureSession* captureSession, Camera_Input* cameraInput,
    Camera_PreviewOutput* previewOutput)
{
    Camera_ErrorCode ret = CAMERA_OK;
    if (previewOutput != nullptr) {
        ret = OH_PreviewOutput_Release(previewOutput);
        if (ret != CAMERA_OK) {
            return ret;
        }
    }
    if (captureSession != nullptr) {
        ret = OH_CaptureSession_Release(captureSession);
        if (ret != CAMERA_OK) {
            return ret;
        }
    }
    if (cameraInput != nullptr) {
        ret = OH_CameraInput_Release(cameraInput);
        if (ret != CAMERA_OK) {
            return ret;
        }
    }
    return ret;
}

struct SceneDetectionTestContext {
    Camera_CaptureSession* captureSession = nullptr;
    Camera_Input* cameraInput = nullptr;
    Camera_PreviewOutput* previewOutput = nullptr;
    OH_Camera_SceneDetection* sceneDetection = nullptr;

    Camera_ErrorCode Init(CameraNdkCommon& common, bool commitConfig = true)
    {
        Camera_ErrorCode ret = PrepareSession(common, &captureSession, &cameraInput);
        if (ret != CAMERA_OK) {
            return ret;
        }
        ret = OH_Camera_CaptureSession_GetSceneDetection(captureSession, &sceneDetection);
        if (ret != CAMERA_OK || sceneDetection == nullptr) {
            return ret == CAMERA_OK ? CAMERA_INVALID_ARGUMENT : ret;
        }
        if (!commitConfig) {
            return CAMERA_OK;
        }
        return Commit(common);
    }

    Camera_ErrorCode Commit(CameraNdkCommon& common)
    {
        return CommitSession(common, captureSession, &previewOutput);
    }

    Camera_ErrorCode Release()
    {
        return ReleaseSession(captureSession, cameraInput, previewOutput);
    }
};

void CheckDetectionResultGettersAbnormal()
{
    OH_Camera_SceneFeatureType type = OH_CAMERA_LOW_LIGHT_BOOST;
    bool isDetected = false;
    EXPECT_EQ(OH_Camera_SceneFeatureDetectionResult_GetFeatureType(nullptr, &type), CAMERA_INVALID_ARGUMENT);
    EXPECT_EQ(OH_Camera_SceneFeatureDetectionResult_IsSceneDetected(nullptr, &isDetected), CAMERA_INVALID_ARGUMENT);

    auto* detectionResult = new OH_Camera_SceneFeatureDetectionResult(OH_CAMERA_LOW_LIGHT_BOOST, true);
    EXPECT_EQ(OH_Camera_SceneFeatureDetectionResult_GetFeatureType(detectionResult, nullptr), CAMERA_INVALID_ARGUMENT);
    EXPECT_EQ(OH_Camera_SceneFeatureDetectionResult_IsSceneDetected(detectionResult, nullptr),
        CAMERA_INVALID_ARGUMENT);
    delete detectionResult;
}

void CheckDetectionResultGettersValid()
{
    auto* detectionResult = new OH_Camera_SceneFeatureDetectionResult(OH_CAMERA_LOW_LIGHT_BOOST, true);
    OH_Camera_SceneFeatureType type = INVALID_FEATURE_TYPE;
    EXPECT_EQ(OH_Camera_SceneFeatureDetectionResult_GetFeatureType(detectionResult, &type), CAMERA_OK);
    EXPECT_EQ(type, OH_CAMERA_LOW_LIGHT_BOOST);
    bool isDetected = false;
    EXPECT_EQ(OH_Camera_SceneFeatureDetectionResult_IsSceneDetected(detectionResult, &isDetected), CAMERA_OK);
    EXPECT_TRUE(isDetected);
    delete detectionResult;

    detectionResult = new OH_Camera_SceneFeatureDetectionResult(OH_CAMERA_LOW_LIGHT_BOOST, false);
    isDetected = true;
    EXPECT_EQ(OH_Camera_SceneFeatureDetectionResult_IsSceneDetected(detectionResult, &isDetected), CAMERA_OK);
    EXPECT_FALSE(isDetected);
    delete detectionResult;
}
} // namespace

void CameraSceneDetectionUnitTest::SetUpTestCase(void)
{
    ASSERT_TRUE(TestToken().GetAllCameraPermission());
}

void CameraSceneDetectionUnitTest::TearDownTestCase(void) {}

void CameraSceneDetectionUnitTest::SetUp(void)
{
    InitCamera();
}

void CameraSceneDetectionUnitTest::TearDown(void)
{
    ReleaseCamera();
}

/*
 * Feature: Framework
 * Function: IsSceneFeatureSupported
 * SubFunction: NA
 * FunctionPoints: NA
 * EnvConditions: NA
 * CaseDescription: Test IsSceneFeatureSupported for both device support and unsupported branches
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_001, TestSize.Level0)
{
    EXPECT_FALSE(OH_Camera_SceneDetection_IsSceneFeatureSupported(nullptr, OH_CAMERA_LOW_LIGHT_BOOST));

    SceneDetectionTestContext ctx;
    ASSERT_EQ(ctx.Init(*this), CAMERA_OK);
    EXPECT_FALSE(OH_Camera_SceneDetection_IsSceneFeatureSupported(ctx.sceneDetection, INVALID_FEATURE_TYPE));

    bool isSupported = OH_Camera_SceneDetection_IsSceneFeatureSupported(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST);
    if (isSupported) {
        EXPECT_TRUE(OH_Camera_SceneDetection_IsSceneFeatureSupported(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST));
        EXPECT_TRUE(OH_Camera_SceneDetection_IsSceneFeatureSupported(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST));
        EXPECT_FALSE(OH_Camera_SceneDetection_IsSceneFeatureSupported(ctx.sceneDetection, INVALID_FEATURE_TYPE));
    } else {
        EXPECT_FALSE(OH_Camera_SceneDetection_IsSceneFeatureSupported(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST));
        EXPECT_FALSE(OH_Camera_SceneDetection_IsSceneFeatureSupported(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST));
        EXPECT_FALSE(OH_Camera_SceneDetection_IsSceneFeatureSupported(ctx.sceneDetection, INVALID_FEATURE_TYPE));
    }
    EXPECT_EQ(ctx.Release(), CAMERA_OK);
}

/*
 * Feature: Framework
 * Function: GetSceneDetection
 * SubFunction: NA
 * FunctionPoints: NA
 * EnvConditions: NA
 * CaseDescription: Test GetSceneDetection for both device support and unsupported branches
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_002, TestSize.Level0)
{
    Camera_ErrorCode ret = OH_Camera_CaptureSession_GetSceneDetection(nullptr, nullptr);
    EXPECT_EQ(ret, CAMERA_INVALID_ARGUMENT);

    SceneDetectionTestContext ctx;
    ASSERT_EQ(ctx.Init(*this), CAMERA_OK);
    EXPECT_EQ(OH_Camera_CaptureSession_GetSceneDetection(ctx.captureSession, nullptr), CAMERA_INVALID_ARGUMENT);

    bool isSupported = OH_Camera_SceneDetection_IsSceneFeatureSupported(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST);
    OH_Camera_SceneDetection* secondSceneDetection = nullptr;
    ret = OH_Camera_CaptureSession_GetSceneDetection(ctx.captureSession, &secondSceneDetection);
    if (isSupported) {
        EXPECT_EQ(ret, CAMERA_OK);
        EXPECT_EQ(secondSceneDetection, ctx.sceneDetection);
    } else {
        EXPECT_EQ(ret, CAMERA_ERROR_CAPABILITY_NOT_SUPPORTED);
        EXPECT_EQ(secondSceneDetection, nullptr);
    }
    EXPECT_EQ(ctx.Release(), CAMERA_OK);
}

/*
 * Feature: Framework
 * Function: SetSceneFeatureEnabled
 * SubFunction: NA
 * FunctionPoints: NA
 * EnvConditions: NA
 * CaseDescription: Test SetSceneFeatureEnabled for both device support and unsupported branches
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_003, TestSize.Level0)
{
    EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(nullptr, OH_CAMERA_LOW_LIGHT_BOOST, true),
        CAMERA_INVALID_ARGUMENT);

    SceneDetectionTestContext ctx;
    ASSERT_EQ(ctx.Init(*this, false), CAMERA_OK);
    EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, INVALID_FEATURE_TYPE, true),
        CAMERA_ERROR_PARAM_OUT_OF_RANGE);

    Camera_ErrorCode preCommitRet = OH_Camera_SceneDetection_SetSceneFeatureEnabled(
        ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, true);
    ASSERT_EQ(ctx.Commit(*this), CAMERA_OK);

    bool isSupported = OH_Camera_SceneDetection_IsSceneFeatureSupported(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST);
    if (isSupported) {
        EXPECT_EQ(preCommitRet, CAMERA_SESSION_NOT_CONFIG);
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, true),
            CAMERA_OK);
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, false),
            CAMERA_OK);
    } else {
        EXPECT_EQ(preCommitRet, CAMERA_ERROR_CAPABILITY_NOT_SUPPORTED);
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, true),
            CAMERA_ERROR_CAPABILITY_NOT_SUPPORTED);
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, false),
            CAMERA_ERROR_CAPABILITY_NOT_SUPPORTED);
    }
    EXPECT_EQ(ctx.Release(), CAMERA_OK);
}

/*
 * Feature: Framework
 * Function: RegisterSceneFeatureDetectionResultCallback and UnregisterSceneFeatureDetectionCallback
 * SubFunction: NA
 * FunctionPoints: NA
 * EnvConditions: NA
 * CaseDescription: Test register and unregister callback for both device support and unsupported branches
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_005, TestSize.Level0)
{
    Camera_ErrorCode ret = OH_Camera_SceneDetection_RegisterSceneFeatureDetectionResultCallback(
        nullptr, nullptr, SceneFeatureDetectionCb);
    EXPECT_EQ(ret, CAMERA_INVALID_ARGUMENT);
    ret = OH_Camera_SceneDetection_UnregisterSceneFeatureDetectionCallback(
        nullptr, nullptr, SceneFeatureDetectionCb);
    EXPECT_EQ(ret, CAMERA_INVALID_ARGUMENT);

    SceneDetectionTestContext ctx;
    ASSERT_EQ(ctx.Init(*this), CAMERA_OK);

    ret = OH_Camera_SceneDetection_RegisterSceneFeatureDetectionResultCallback(ctx.sceneDetection, nullptr, nullptr);
    EXPECT_EQ(ret, CAMERA_INVALID_ARGUMENT);
    ret = OH_Camera_SceneDetection_UnregisterSceneFeatureDetectionCallback(ctx.sceneDetection, nullptr, nullptr);
    EXPECT_EQ(ret, CAMERA_INVALID_ARGUMENT);

    void* context = static_cast<void*>(this);
    ret = OH_Camera_SceneDetection_UnregisterSceneFeatureDetectionCallback(
        ctx.sceneDetection, context, SceneFeatureDetectionCb);
    EXPECT_EQ(ret, CAMERA_OK);

    bool isSupported = OH_Camera_SceneDetection_IsSceneFeatureSupported(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST);
    if (isSupported) {
        ret = OH_Camera_SceneDetection_RegisterSceneFeatureDetectionResultCallback(
            ctx.sceneDetection, context, SceneFeatureDetectionCb);
        EXPECT_EQ(ret, CAMERA_OK);
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, true),
            CAMERA_OK);
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, false),
            CAMERA_OK);
    } else {
        ret = OH_Camera_SceneDetection_RegisterSceneFeatureDetectionResultCallback(
            ctx.sceneDetection, context, SceneFeatureDetectionCb);
        EXPECT_EQ(ret, CAMERA_OK);
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, true),
            CAMERA_ERROR_CAPABILITY_NOT_SUPPORTED);
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, false),
            CAMERA_ERROR_CAPABILITY_NOT_SUPPORTED);
    }
    ret = OH_Camera_SceneDetection_UnregisterSceneFeatureDetectionCallback(
        ctx.sceneDetection, context, SceneFeatureDetectionCb);
    EXPECT_EQ(ret, CAMERA_OK);
    EXPECT_EQ(ctx.Release(), CAMERA_OK);
}

/*
 * Feature: Framework
 * Function: RegisterSceneFeatureDetectionResultCallback and UnregisterSceneFeatureDetectionCallback
 * SubFunction: NA
 * FunctionPoints: NA
 * EnvConditions: NA
 * CaseDescription: Test register and unregister the scene feature detection callback for both branches
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_006, TestSize.Level0)
{
    SceneDetectionTestContext ctx;
    ASSERT_EQ(ctx.Init(*this), CAMERA_OK);
    void* context = static_cast<void*>(this);

    bool isSupported = OH_Camera_SceneDetection_IsSceneFeatureSupported(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST);
    Camera_ErrorCode ret = OH_Camera_SceneDetection_RegisterSceneFeatureDetectionResultCallback(
        ctx.sceneDetection, context, SceneFeatureDetectionCb);
    EXPECT_EQ(ret, CAMERA_OK);
    ret = OH_Camera_SceneDetection_RegisterSceneFeatureDetectionResultCallback(
        ctx.sceneDetection, context, SceneFeatureDetectionCb);
    EXPECT_EQ(ret, CAMERA_OK);

    if (isSupported) {
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, true),
            CAMERA_OK);
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, false),
            CAMERA_OK);
    } else {
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, true),
            CAMERA_ERROR_CAPABILITY_NOT_SUPPORTED);
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, false),
            CAMERA_ERROR_CAPABILITY_NOT_SUPPORTED);
    }

    ret = OH_Camera_SceneDetection_UnregisterSceneFeatureDetectionCallback(
        ctx.sceneDetection, context, SceneFeatureDetectionCb);
    EXPECT_EQ(ret, CAMERA_OK);
    ret = OH_Camera_SceneDetection_UnregisterSceneFeatureDetectionCallback(
        ctx.sceneDetection, context, SceneFeatureDetectionCb);
    EXPECT_EQ(ret, CAMERA_OK);
    EXPECT_EQ(ctx.Release(), CAMERA_OK);
}

/*
 * Feature: Framework
 * Function: SceneFeatureDetectionResult GetFeatureType and IsSceneDetected
 * SubFunction: NA
 * FunctionPoints: NA
 * EnvConditions: NA
 * CaseDescription: Test the detection result getters with abnormal parameters for both branches
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_007, TestSize.Level0)
{
    SceneDetectionTestContext ctx;
    ASSERT_EQ(ctx.Init(*this), CAMERA_OK);

    bool isSupported = OH_Camera_SceneDetection_IsSceneFeatureSupported(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST);
    if (isSupported) {
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, true),
            CAMERA_OK);
        CheckDetectionResultGettersAbnormal();
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, false),
            CAMERA_OK);
    } else {
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, true),
            CAMERA_ERROR_CAPABILITY_NOT_SUPPORTED);
        CheckDetectionResultGettersAbnormal();
    }
    EXPECT_EQ(ctx.Release(), CAMERA_OK);
}

/*
 * Feature: Framework
 * Function: SceneFeatureDetectionResult GetFeatureType and IsSceneDetected
 * SubFunction: NA
 * FunctionPoints: NA
 * EnvConditions: NA
 * CaseDescription: Test the detection result getters with valid parameters for both branches
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_008, TestSize.Level0)
{
    SceneDetectionTestContext ctx;
    ASSERT_EQ(ctx.Init(*this), CAMERA_OK);

    bool isSupported = OH_Camera_SceneDetection_IsSceneFeatureSupported(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST);
    if (isSupported) {
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, true),
            CAMERA_OK);
        CheckDetectionResultGettersValid();
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, false),
            CAMERA_OK);
    } else {
        EXPECT_EQ(OH_Camera_SceneDetection_SetSceneFeatureEnabled(ctx.sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, true),
            CAMERA_ERROR_CAPABILITY_NOT_SUPPORTED);
        CheckDetectionResultGettersValid();
    }
    EXPECT_EQ(ctx.Release(), CAMERA_OK);
}
} // CameraStandard
} // OHOS
