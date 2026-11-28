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

#include "scene_detection_impl.h"
#include <new>
#include <unordered_map>
#include <utility>
#include "camera_log.h"
#include "camera_util.h"
#include "capture_scene_const.h"
#include "camera_error_code.h"

namespace {
const std::unordered_map<OH_Camera_SceneFeatureType, OHOS::CameraStandard::SceneFeature> g_ndkToFwSceneFeature = {
    { OH_CAMERA_LOW_LIGHT_BOOST, OHOS::CameraStandard::FEATURE_LOW_LIGHT_BOOST },
};

const std::unordered_map<OHOS::CameraStandard::SceneFeature, OH_Camera_SceneFeatureType> g_fwToNdkSceneFeature = {
    { OHOS::CameraStandard::FEATURE_LOW_LIGHT_BOOST, OH_CAMERA_LOW_LIGHT_BOOST },
};

class SceneFeatureDetectionStatusCallback : public OHOS::CameraStandard::FeatureDetectionStatusCallback {
public:
    SceneFeatureDetectionStatusCallback(void* context, OH_Camera_SceneDetection_OnFeatureDetection callback)
        : context_(context), callback_(callback) {}
    ~SceneFeatureDetectionStatusCallback() = default;

    void OnFeatureDetectionStatusChanged(OHOS::CameraStandard::SceneFeature feature,
        FeatureDetectionStatus status) override
    {
        MEDIA_INFO_LOG("SceneFeatureDetectionStatusCallback::OnFeatureDetectionStatusChanged is called!");
        auto it = g_fwToNdkSceneFeature.find(feature);
        if (it == g_fwToNdkSceneFeature.end()) {
            return;
        }
        bool isDetected = status == OHOS::CameraStandard::FeatureDetectionStatusCallback::ACTIVE;
        auto* result = new (std::nothrow) OH_Camera_SceneFeatureDetectionResult(it->second, isDetected);
        CHECK_RETURN_ELOG(result == nullptr, "create scene feature detection result failed");
        callback_(context_, result);
        delete result;
    }

    bool IsFeatureSubscribed(OHOS::CameraStandard::SceneFeature feature) override
    {
        return feature == OHOS::CameraStandard::FEATURE_LOW_LIGHT_BOOST;
    }

private:
    void* context_ = nullptr;
    OH_Camera_SceneDetection_OnFeatureDetection callback_ = nullptr;
};
} // namespace

OH_Camera_SceneDetection::OH_Camera_SceneDetection(
    const OHOS::sptr<OHOS::CameraStandard::CaptureSession> &innerCaptureSession)
    : innerCaptureSession_(innerCaptureSession)
{
}

OH_Camera_SceneDetection::~OH_Camera_SceneDetection()
{
    std::lock_guard<std::mutex> lock(callbackMutex);
    if (innerCaptureSession_ != nullptr) {
        innerCaptureSession_->SetFeatureDetectionStatusCallback(nullptr);
    }
    featureDetectionCallback_.reset();
    this->context = nullptr;
    callback_ = nullptr;
}

bool OH_Camera_SceneDetection::IsSceneFeatureSupported(OH_Camera_SceneFeatureType type) const
{
    auto it = g_ndkToFwSceneFeature.find(type);
    if (it == g_ndkToFwSceneFeature.end()) {
        return false;
    }
    CHECK_RETURN_RET_ELOG(innerCaptureSession_ == nullptr, false,
        "IsSceneFeatureSupported innerCaptureSession is null");
    return innerCaptureSession_->IsFeatureSupported(it->second);
}

Camera_ErrorCode OH_Camera_SceneDetection::SetSceneFeatureEnabled(
    OH_Camera_SceneFeatureType type, bool enable) const
{
    CHECK_RETURN_RET_ELOG(innerCaptureSession_ == nullptr, CAMERA_SERVICE_FATAL_ERROR,
        "SetSceneFeatureEnabled innerCaptureSession is null");
    auto it = g_ndkToFwSceneFeature.find(type);
    int32_t ret = innerCaptureSession_->EnableFeature(it->second, enable);
    if (ret == static_cast<int32_t>(OHOS::CameraStandard::CameraErrorCode::OPERATION_NOT_ALLOWED)) {
        return CAMERA_ERROR_CAPABILITY_NOT_SUPPORTED;
    }
    return OHOS::CameraStandard::FrameworkToNdkCameraError(ret);
}

Camera_ErrorCode OH_Camera_SceneDetection::RegisterCallback(void* context,
    OH_Camera_SceneDetection_OnFeatureDetection callback)
{
    MEDIA_INFO_LOG("OH_Camera_SceneDetection::RegisterCallback is called");
    CHECK_RETURN_RET_ELOG(innerCaptureSession_ == nullptr, CAMERA_SERVICE_FATAL_ERROR,
        "RegisterCallback innerCaptureSession is null");
    CHECK_PRINT_ELOG(callback == nullptr, "RegisterCallback callback is null");
    std::lock_guard<std::mutex> lock(callbackMutex);
    if (featureDetectionCallback_ != nullptr && this->context == context && callback_ == callback) {
        MEDIA_INFO_LOG("RegisterCallback callback is already registered");
        return CAMERA_OK;
    }
    std::shared_ptr<SceneFeatureDetectionStatusCallback> statusCallback =
        std::make_shared<SceneFeatureDetectionStatusCallback>(context, callback);
    CHECK_RETURN_RET_ELOG(statusCallback == nullptr, CAMERA_SERVICE_FATAL_ERROR, "create innerCallback failed!");
    featureDetectionCallback_ = statusCallback;
    this->context = context;
    callback_ = callback;
    innerCaptureSession_->SetFeatureDetectionStatusCallback(statusCallback);
    return CAMERA_OK;
}

Camera_ErrorCode OH_Camera_SceneDetection::UnregisterCallback(void* context,
    OH_Camera_SceneDetection_OnFeatureDetection callback)
{
    MEDIA_INFO_LOG("OH_Camera_SceneDetection::UnregisterCallback is called");
    CHECK_RETURN_RET_ELOG(innerCaptureSession_ == nullptr, CAMERA_INVALID_ARGUMENT,
        "UnregisterCallback innerCaptureSession is null");
    std::lock_guard<std::mutex> lock(callbackMutex);
    if (featureDetectionCallback_ == nullptr || this->context != context || callback_ != callback) {
        MEDIA_INFO_LOG("UnregisterCallback no registered callback matched");
        return CAMERA_OK;
    }
    innerCaptureSession_->SetFeatureDetectionStatusCallback(nullptr);
    featureDetectionCallback_.reset();
    this->context = nullptr;
    callback_ = nullptr;
    return CAMERA_OK;
}

OH_Camera_SceneFeatureType OH_Camera_SceneFeatureDetectionResult::GetFeatureType() const
{
    return featureType_;
}

bool OH_Camera_SceneFeatureDetectionResult::IsSceneDetected() const
{
    return isDetected;
}
