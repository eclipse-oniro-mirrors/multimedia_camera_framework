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

/**
 * @addtogroup Camera
 * @{
 *
 * @brief 提供相机模组的C接口定义。
 *
 * @since 26.1.0
 */

/**
 * @file scene_detection.h
 *
 * @brief 本文档提供场景检测相关的接口定义，相机场景检测是指在识别到对应场景后，可以通过监听接口获取对应的场景信息，
 * 由应用按需启用针对该场景的功能增强，比如，在检测到暗光增强场景后，系统将该场景信息返回给应用，应用启用该增强特性后，
 * 相机会拉长曝光时长，以提升暗光的拍摄效果。
 *
 * @syscap SystemCapability.Multimedia.Camera.Core
 * @include <ohcamera/scene_detection.h>
 * @library libohcamera.so
 * @kit CameraKit
 * @since 26.1.0
 */

#ifndef NATIVE_INCLUDE_CAMERA_SCENE_DETECTION_H
#define NATIVE_INCLUDE_CAMERA_SCENE_DETECTION_H

#include <stdbool.h>
#include <stdint.h>
#include "camera.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief 相机场景特性类型枚举定义。
 *
 * @since 26.1.0
 */
typedef enum OH_Camera_SceneFeatureType {
    /**
     * 暗光增强，根据环境的亮度动态调整曝光的时长。
     *
     * @since 26.1.0
     */
    OH_CAMERA_LOW_LIGHT_BOOST = 0
} OH_Camera_SceneFeatureType;

/**
 * @brief 场景特性检测结果。
 * 注册监听场景检测接口后，可通过{@link OH_Camera_SceneDetection_OnFeatureDetection}回调得到检测结果的指针。
 *
 * @since 26.1.0
 */
typedef struct OH_Camera_SceneFeatureDetectionResult OH_Camera_SceneFeatureDetectionResult;

/**
 * @brief 场景检测结构体定义。
 * 可通过调用{@link OH_CaptureSession_GetSceneDetection} 获取场景检测对象的指针，该指针的生命周期由CaptureSession管控，
 * 调用者无需释放。
 *
 * @since 26.1.0
 */
typedef struct OH_Camera_SceneDetection OH_Camera_SceneDetection;

/**
 * @brief 定义场景检测特性（比如暗光增强）的回调函数。
 *
 * @param context [in] 用户通过{@link OH_Camera_SceneDetection_RegisterSceneFeatureDetectionResultCallback}传入的上下文。
 * @param detectionResult [in] 回调返回的指向{@link OH_Camera_SceneFeatureDetectionResult} 的指针，仅回调期间有效。
 * @since 26.1.0
 */
typedef void (*OH_Camera_SceneDetection_OnFeatureDetection)(void *context,
    OH_Camera_SceneFeatureDetectionResult *detectionResult);

/**
 * @brief 获取检测结果的特性类型。
 *
 * @param detectionResult [in] 指向{@link OH_Camera_SceneFeatureDetectionResult} 实例的指针。
 * @param type [out] 指向{@link OH_Camera_SceneFeatureType}的指针，用于接收场景特性类型。
 * @return <ul>
 *         <li>{@link CAMERA_OK}: 操作成功。</li>
 *         <li>{@link CAMERA_INVALID_ARGUMENT}: 缺少参数或参数类型不正确。</li>
 *         </ul>
 * @since 26.1.0
 */
Camera_ErrorCode OH_Camera_SceneFeatureDetectionResult_GetFeatureType(
    const OH_Camera_SceneFeatureDetectionResult *detectionResult, OH_Camera_SceneFeatureType *type);

/**
 * @brief 查询某个特性场景是否被相机检测到。
 *
 * @param detectionResult [in] 指向 {@link OH_Camera_SceneFeatureDetectionResult} 实例的指针。
 * @param isDetected [out] 指向结果的指针，返回true表示场景被检测到，返回false表示场景未被检测到。
 * @return <ul>
 *         <li>{@link CAMERA_OK}: 操作成功。</li>
 *         <li>{@link CAMERA_INVALID_ARGUMENT}: 缺少参数或参数类型不正确。</li>
 *         </ul>
 * @since 26.1.0
 */
Camera_ErrorCode OH_Camera_SceneFeatureDetectionResult_IsSceneDetected(
    const OH_Camera_SceneFeatureDetectionResult *detectionResult, bool *isDetected);

/**
 * @brief 查询指定的场景是否支持被检测。
 *
 * @param sceneDetection [in] 指向 {@link OH_Camera_SceneDetection} 实例的指针。
 * @param type [in] 要查询的场景特性类型 {@link OH_Camera_SceneFeatureType}。
 * @return 返回true表示支持此场景特性，返回false表示不支持。
 * @since 26.1.0
 */
bool OH_Camera_SceneDetection_IsSceneFeatureSupported(const OH_Camera_SceneDetection *sceneDetection,
    OH_Camera_SceneFeatureType type);

/**
 * @brief 启用或关闭指定场景特性。
 *
 * @param sceneDetection [in] 指向场景检测 {@link OH_Camera_SceneDetection} 实例的指针。
 * @param type [in] 目标场景特性类型 {@link OH_Camera_SceneFeatureType}。
 * @param enable [in] true表示启用场景特性，false表示关闭场景特性。
 * @return <ul>
 *         <li>{@link CAMERA_OK}: 操作成功。</li>
 *         <li>{@link CAMERA_INVALID_ARGUMENT}: 缺少参数或参数类型不正确。</li>
 *         <li>{@link CAMERA_ERROR_CAPABILITY_NOT_SUPPORTED}: 特性不支持。</li>
 *         <li>{@link CAMERA_SESSION_NOT_CONFIG}: 会话未完成配置。</li>
 *         <li>{@link CAMERA_ERROR_PARAM_OUT_OF_RANGE}: 枚举参数超出类型范围。</li>
 *         </ul>
 * @since 26.1.0
 */
Camera_ErrorCode OH_Camera_SceneDetection_SetSceneFeatureEnabled(
    const OH_Camera_SceneDetection *sceneDetection, OH_Camera_SceneFeatureType type, bool enable);

/**
 * @brief 注册场景特性检测结果的回调函数。
 *
 * 注册此回调后，当场景检测发生变化时，会调用该回调。
 *
 * @param sceneDetection [in] 指向场景检测 {@link OH_Camera_SceneDetection} 实例的指针。
 * @param context [in] 指向自定义上下文的指针。
 * @param callback [in] 注册的回调函数{@link OH_Camera_SceneDetection_OnFeatureDetection}。
 * @return <ul>
 *         <li>{@link CAMERA_OK}: 操作成功。</li>
 *         <li>{@link CAMERA_INVALID_ARGUMENT}: 缺少参数或参数类型不正确。</li>
 *         </ul>
 * @since 26.1.0
 */
Camera_ErrorCode OH_Camera_SceneDetection_RegisterSceneFeatureDetectionResultCallback(
    OH_Camera_SceneDetection *sceneDetection, void *context,
    OH_Camera_SceneDetection_OnFeatureDetection callback);

/**
 * @brief 取消注册场景特性检测结果的回调函数。
 *
 * @param sceneDetection [in] 指向场景检测 {@link OH_Camera_SceneDetection} 实例的指针。
 * @param context [in] 指向自定义上下文的指针。
 * @param callback [in] 注销的回调函数{@link OH_Camera_SceneDetection_OnFeatureDetection}。
 * @return <ul>
 *         <li>{@link CAMERA_OK}: 操作成功。</li>
 *         <li>{@link CAMERA_INVALID_ARGUMENT}: 缺少参数或参数类型不正确。</li>
 *         </ul>
 * @since 26.1.0
 */
Camera_ErrorCode OH_Camera_SceneDetection_UnregisterSceneFeatureDetectionCallback(
    OH_Camera_SceneDetection *sceneDetection, void *context,
    OH_Camera_SceneDetection_OnFeatureDetection callback);

#ifdef __cplusplus
}
#endif

#endif // NATIVE_INCLUDE_CAMERA_SCENE_DETECTION_H
/** @} */
