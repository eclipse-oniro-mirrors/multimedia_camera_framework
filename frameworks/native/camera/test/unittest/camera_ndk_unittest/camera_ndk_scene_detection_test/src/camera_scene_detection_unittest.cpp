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

OH_Camera_SceneDetection* CreateSceneDetection(Camera_Manager* cameraManager,
    Camera_CaptureSession** captureSession)
{
    Camera_ErrorCode ret = OH_CameraManager_CreateCaptureSession(cameraManager, captureSession);
    EXPECT_EQ(ret, CAMERA_OK);
    if (*captureSession == nullptr) {
        return nullptr;
    }
    OH_Camera_SceneDetection* sceneDetection = nullptr;
    ret = OH_CaptureSession_GetSceneDetection(*captureSession, &sceneDetection);
    EXPECT_EQ(ret, CAMERA_OK);
    return sceneDetection;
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
 * CaseDescription: Test IsSceneFeatureSupported with abnormal branch
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_001, TestSize.Level0)
{
    EXPECT_FALSE(OH_Camera_SceneDetection_IsSceneFeatureSupported(nullptr, OH_CAMERA_LOW_LIGHT_BOOST));
    Camera_CaptureSession* captureSession = nullptr;
    OH_Camera_SceneDetection* sceneDetection = CreateSceneDetection(cameraManager, &captureSession);
    ASSERT_NE(sceneDetection, nullptr);
    EXPECT_FALSE(OH_Camera_SceneDetection_IsSceneFeatureSupported(sceneDetection, INVALID_FEATURE_TYPE));
    EXPECT_EQ(OH_CaptureSession_Release(captureSession), CAMERA_OK);
}

/*
 * Feature: Framework
 * Function: IsSceneFeatureSupported
 * SubFunction: NA
 * FunctionPoints: NA
 * EnvConditions: NA
 * CaseDescription: Test IsSceneFeatureSupported with the low light boost feature
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_002, TestSize.Level0)
{
    Camera_CaptureSession* captureSession = nullptr;
    OH_Camera_SceneDetection* sceneDetection = CreateSceneDetection(cameraManager, &captureSession);
    ASSERT_NE(sceneDetection, nullptr);
    bool isSupported = OH_Camera_SceneDetection_IsSceneFeatureSupported(sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST);
    EXPECT_EQ(isSupported, OH_Camera_SceneDetection_IsSceneFeatureSupported(sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST));
    EXPECT_EQ(OH_CaptureSession_Release(captureSession), CAMERA_OK);
}

/*
 * Feature: Framework
 * Function: SetSceneFeatureEnabled
 * SubFunction: NA
 * FunctionPoints: NA
 * EnvConditions: NA
 * CaseDescription: Test SetSceneFeatureEnabled with abnormal branch
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_003, TestSize.Level0)
{
    Camera_ErrorCode ret = OH_Camera_SceneDetection_SetSceneFeatureEnabled(nullptr, OH_CAMERA_LOW_LIGHT_BOOST, true);
    EXPECT_EQ(ret, CAMERA_INVALID_ARGUMENT);
    Camera_CaptureSession* captureSession = nullptr;
    OH_Camera_SceneDetection* sceneDetection = CreateSceneDetection(cameraManager, &captureSession);
    ASSERT_NE(sceneDetection, nullptr);
    ret = OH_Camera_SceneDetection_SetSceneFeatureEnabled(sceneDetection, INVALID_FEATURE_TYPE, true);
    EXPECT_EQ(ret, CAMERA_ERROR_PARAM_OUT_OF_RANGE);
    EXPECT_EQ(OH_CaptureSession_Release(captureSession), CAMERA_OK);
}

/*
 * Feature: Framework
 * Function: SetSceneFeatureEnabled
 * SubFunction: NA
 * FunctionPoints: NA
 * EnvConditions: NA
 * CaseDescription: Test SetSceneFeatureEnabled with the low light boost feature
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_004, TestSize.Level0)
{
    Camera_CaptureSession* captureSession = nullptr;
    OH_Camera_SceneDetection* sceneDetection = CreateSceneDetection(cameraManager, &captureSession);
    ASSERT_NE(sceneDetection, nullptr);
    Camera_ErrorCode ret = OH_Camera_SceneDetection_SetSceneFeatureEnabled(
        sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, true);
    EXPECT_NE(ret, CAMERA_INVALID_ARGUMENT);
    ret = OH_Camera_SceneDetection_SetSceneFeatureEnabled(sceneDetection, OH_CAMERA_LOW_LIGHT_BOOST, false);
    EXPECT_NE(ret, CAMERA_INVALID_ARGUMENT);
    EXPECT_EQ(OH_CaptureSession_Release(captureSession), CAMERA_OK);
}

/*
 * Feature: Framework
 * Function: RegisterSceneFeatureDetectionResultCallback and UnregisterSceneFeatureDetectionCallback
 * SubFunction: NA
 * FunctionPoints: NA
 * EnvConditions: NA
 * CaseDescription: Test register and unregister callback with abnormal branch
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_005, TestSize.Level0)
{
    Camera_ErrorCode ret = OH_Camera_SceneDetection_RegisterSceneFeatureDetectionResultCallback(
        nullptr, nullptr, SceneFeatureDetectionCb);
    EXPECT_EQ(ret, CAMERA_INVALID_ARGUMENT);
    ret = OH_Camera_SceneDetection_UnregisterSceneFeatureDetectionCallback(
        nullptr, nullptr, SceneFeatureDetectionCb);
    EXPECT_EQ(ret, CAMERA_INVALID_ARGUMENT);
    Camera_CaptureSession* captureSession = nullptr;
    OH_Camera_SceneDetection* sceneDetection = CreateSceneDetection(cameraManager, &captureSession);
    ASSERT_NE(sceneDetection, nullptr);
    ret = OH_Camera_SceneDetection_RegisterSceneFeatureDetectionResultCallback(
        sceneDetection, nullptr, nullptr);
    EXPECT_EQ(ret, CAMERA_INVALID_ARGUMENT);
    ret = OH_Camera_SceneDetection_UnregisterSceneFeatureDetectionCallback(
        sceneDetection, nullptr, nullptr);
    EXPECT_EQ(ret, CAMERA_INVALID_ARGUMENT);
    ret = OH_Camera_SceneDetection_UnregisterSceneFeatureDetectionCallback(
        sceneDetection, nullptr, SceneFeatureDetectionCb);
    EXPECT_EQ(ret, CAMERA_OK);
    EXPECT_EQ(OH_CaptureSession_Release(captureSession), CAMERA_OK);
}

/*
 * Feature: Framework
 * Function: RegisterSceneFeatureDetectionResultCallback and UnregisterSceneFeatureDetectionCallback
 * SubFunction: NA
 * FunctionPoints: NA
 * EnvConditions: NA
 * CaseDescription: Test register and unregister the scene feature detection callback
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_006, TestSize.Level0)
{
    Camera_CaptureSession* captureSession = nullptr;
    OH_Camera_SceneDetection* sceneDetection = CreateSceneDetection(cameraManager, &captureSession);
    ASSERT_NE(sceneDetection, nullptr);
    void* context = static_cast<void*>(this);
    Camera_ErrorCode ret = OH_Camera_SceneDetection_RegisterSceneFeatureDetectionResultCallback(
        sceneDetection, context, SceneFeatureDetectionCb);
    EXPECT_EQ(ret, CAMERA_OK);
    ret = OH_Camera_SceneDetection_UnregisterSceneFeatureDetectionCallback(
        sceneDetection, context, SceneFeatureDetectionCb);
    EXPECT_EQ(ret, CAMERA_OK);
    ret = OH_Camera_SceneDetection_UnregisterSceneFeatureDetectionCallback(
        sceneDetection, context, SceneFeatureDetectionCb);
    EXPECT_EQ(ret, CAMERA_OK);
    EXPECT_EQ(OH_CaptureSession_Release(captureSession), CAMERA_OK);
}

/*
 * Feature: Framework
 * Function: SceneFeatureDetectionResult GetFeatureType and IsSceneDetected
 * SubFunction: NA
 * FunctionPoints: NA
 * EnvConditions: NA
 * CaseDescription: Test the detection result getters with abnormal branch
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_007, TestSize.Level0)
{
    OH_Camera_SceneFeatureType type = OH_CAMERA_LOW_LIGHT_BOOST;
    bool isDetected = false;
    Camera_ErrorCode ret = OH_Camera_SceneFeatureDetectionResult_GetFeatureType(nullptr, &type);
    EXPECT_EQ(ret, CAMERA_INVALID_ARGUMENT);
    ret = OH_Camera_SceneFeatureDetectionResult_IsSceneDetected(nullptr, &isDetected);
    EXPECT_EQ(ret, CAMERA_INVALID_ARGUMENT);
    auto* detectionResult = new OH_Camera_SceneFeatureDetectionResult(OH_CAMERA_LOW_LIGHT_BOOST, true);
    ret = OH_Camera_SceneFeatureDetectionResult_GetFeatureType(detectionResult, nullptr);
    EXPECT_EQ(ret, CAMERA_INVALID_ARGUMENT);
    ret = OH_Camera_SceneFeatureDetectionResult_IsSceneDetected(detectionResult, nullptr);
    EXPECT_EQ(ret, CAMERA_INVALID_ARGUMENT);
    delete detectionResult;
}

/*
 * Feature: Framework
 * Function: SceneFeatureDetectionResult GetFeatureType and IsSceneDetected
 * SubFunction: NA
 * FunctionPoints: NA
 * EnvConditions: NA
 * CaseDescription: Test the detection result getters with valid parameters
 */
HWTEST_F(CameraSceneDetectionUnitTest, camera_scene_detection_unittest_008, TestSize.Level0)
{
    auto* detectionResult = new OH_Camera_SceneFeatureDetectionResult(OH_CAMERA_LOW_LIGHT_BOOST, true);
    OH_Camera_SceneFeatureType type = INVALID_FEATURE_TYPE;
    Camera_ErrorCode ret = OH_Camera_SceneFeatureDetectionResult_GetFeatureType(detectionResult, &type);
    EXPECT_EQ(ret, CAMERA_OK);
    EXPECT_EQ(type, OH_CAMERA_LOW_LIGHT_BOOST);
    bool isDetected = false;
    ret = OH_Camera_SceneFeatureDetectionResult_IsSceneDetected(detectionResult, &isDetected);
    EXPECT_EQ(ret, CAMERA_OK);
    EXPECT_TRUE(isDetected);
    delete detectionResult;

    detectionResult = new OH_Camera_SceneFeatureDetectionResult(OH_CAMERA_LOW_LIGHT_BOOST, false);
    isDetected = true;
    ret = OH_Camera_SceneFeatureDetectionResult_IsSceneDetected(detectionResult, &isDetected);
    EXPECT_EQ(ret, CAMERA_OK);
    EXPECT_FALSE(isDetected);
    delete detectionResult;
}
} // CameraStandard
} // OHOS
