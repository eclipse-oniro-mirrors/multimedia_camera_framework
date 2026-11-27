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

#include "kits/native/include/camera/scene_detection.h"
#include "camera_log.h"
#include "impl/scene_detection_impl.h"

#ifdef __cplusplus
extern "C" {
#endif

bool OH_Camera_SceneDetection_IsSceneFeatureSupported(const OH_Camera_SceneDetection* sceneDetection,
    OH_Camera_SceneFeatureType type)
{
    CHECK_RETURN_RET_ELOG(sceneDetection == nullptr, false, "Invalid argument, sceneDetection is null!");
    return sceneDetection->IsSceneFeatureSupported(type);
}

Camera_ErrorCode OH_Camera_SceneDetection_SetSceneFeatureEnabled(
    const OH_Camera_SceneDetection* sceneDetection, OH_Camera_SceneFeatureType type, bool enable)
{
    CHECK_RETURN_RET_ELOG(sceneDetection == nullptr, CAMERA_INVALID_ARGUMENT,
        "SetSceneFeatureEnabled scene detection object is null!");
    CHECK_RETURN_RET_ELOG(type != OH_CAMERA_LOW_LIGHT_BOOST, CAMERA_ERROR_PARAM_OUT_OF_RANGE,
        "Parameter out of the range. The type value is invalid. Check the SceneFeatureType enum for valid values.");
    return sceneDetection->SetSceneFeatureEnabled(type, enable);
}

Camera_ErrorCode OH_Camera_SceneDetection_RegisterSceneFeatureDetectionResultCallback(
    OH_Camera_SceneDetection* sceneDetection, void* context,
    OH_Camera_SceneDetection_OnFeatureDetection callback)
{
    CHECK_RETURN_RET_ELOG(sceneDetection == nullptr || callback == nullptr, CAMERA_INVALID_ARGUMENT,
        "Invalid argument, sceneDetection or callback is null!");
    return sceneDetection->RegisterCallback(context, callback);
}

Camera_ErrorCode OH_Camera_SceneDetection_UnregisterSceneFeatureDetectionCallback(
    OH_Camera_SceneDetection* sceneDetection, void* context,
    OH_Camera_SceneDetection_OnFeatureDetection callback)
{
    CHECK_RETURN_RET_ELOG(sceneDetection == nullptr || callback == nullptr, CAMERA_INVALID_ARGUMENT,
        "Invalid argument, sceneDetection or callback is null!");
    return sceneDetection->UnregisterCallback(context, callback);
}

Camera_ErrorCode OH_Camera_SceneFeatureDetectionResult_GetFeatureType(
    const OH_Camera_SceneFeatureDetectionResult* detectionResult, OH_Camera_SceneFeatureType* type)
{
    MEDIA_DEBUG_LOG("OH_Camera_SceneFeatureDetectionResult_GetFeatureType is called");
    CHECK_RETURN_RET_ELOG(detectionResult == nullptr, CAMERA_INVALID_ARGUMENT,
        "Invalid argument, detectionResult is null!");
    CHECK_RETURN_RET_ELOG(type == nullptr, CAMERA_INVALID_ARGUMENT, "Invalid argument, type is null!");
    *type = detectionResult->GetFeatureType();
    return CAMERA_OK;
}

Camera_ErrorCode OH_Camera_SceneFeatureDetectionResult_IsSceneDetected(
    const OH_Camera_SceneFeatureDetectionResult* detectionResult, bool* isDetected)
{
    MEDIA_DEBUG_LOG("OH_Camera_SceneFeatureDetectionResult_IsSceneDetected is called");
    CHECK_RETURN_RET_ELOG(detectionResult == nullptr, CAMERA_INVALID_ARGUMENT,
        "Invalid argument, detectionResult is null!");
    CHECK_RETURN_RET_ELOG(isDetected == nullptr, CAMERA_INVALID_ARGUMENT, "Invalid argument, isDetected is null!");
    *isDetected = detectionResult->IsSceneDetected();
    return CAMERA_OK;
}

#ifdef __cplusplus
}
#endif
