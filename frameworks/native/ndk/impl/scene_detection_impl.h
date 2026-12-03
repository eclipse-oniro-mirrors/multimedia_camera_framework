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

#ifndef OHOS_SCENE_DETECTION_IMPL_H
#define OHOS_SCENE_DETECTION_IMPL_H

#include <memory>
#include <mutex>
#include <vector>
#include "kits/native/include/camera/camera.h"
#include "kits/native/include/camera/scene_detection.h"
#include "session/capture_session.h"

struct OH_Camera_SceneFeatureDetectionResult {
public:
    OH_Camera_SceneFeatureDetectionResult(OH_Camera_SceneFeatureType featureType, bool isDetected)
        : featureType_(featureType), isDetected_(isDetected) {}
    ~OH_Camera_SceneFeatureDetectionResult() = default;

    OH_Camera_SceneFeatureType GetFeatureType() const;
    bool IsSceneDetected() const;

private:
    OH_Camera_SceneFeatureType featureType_;
    bool isDetected_;
};

struct OH_Camera_SceneDetection {
public:
    explicit OH_Camera_SceneDetection(const OHOS::sptr<OHOS::CameraStandard::CaptureSession> &innerCaptureSession);
    ~OH_Camera_SceneDetection();

    bool IsSceneFeatureSupported(OH_Camera_SceneFeatureType type) const;
    Camera_ErrorCode SetSceneFeatureEnabled(OH_Camera_SceneFeatureType type, bool enable) const;
    Camera_ErrorCode RegisterCallback(void* context, OH_Camera_SceneDetection_OnFeatureDetection callback);
    Camera_ErrorCode UnregisterCallback(void* context, OH_Camera_SceneDetection_OnFeatureDetection callback);

private:
    OHOS::wptr<OHOS::CameraStandard::CaptureSession> innerCaptureSession_;
    std::mutex callbackMutex;
    std::shared_ptr<OHOS::CameraStandard::FeatureDetectionStatusCallback> featureDetectionCallback_;
    void* context_ = nullptr;
    OH_Camera_SceneDetection_OnFeatureDetection callback_ = nullptr;
};

#endif // OHOS_SCENE_DETECTION_IMPL_H
