//
//  WCSandbox.h
//  沙盒扩展获取 + 微信数据容器定位。
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// 本 App 签名里带的所有 App Group。
NSArray<NSString *> *WCEntitledAppGroups(void);

/// 选出一个可用的 App Group（优先本工程自己的）。
NSString *_Nullable WCResolvedAppGroup(void);

/// 为 path 申请沙盒扩展。成功返回 handle（>=0），失败返回 -1。
/// method 输出本次成功/失败的原因说明，用于诊断。
int64_t WCGrantAccess(NSString *path, NSString *_Nullable *_Nullable method);

/// 释放 WCGrantAccess 拿到的 handle。
void WCReleaseAccess(int64_t handle);

/// 定位微信的 Data 容器根目录，例如
/// /private/var/mobile/Containers/Data/Application/<UUID>
/// 失败返回 nil，diagnostic 输出尝试过程。
NSString *_Nullable WCWeChatDataContainer(NSString *_Nullable *_Nullable diagnostic);

/// 在微信 Data 容器里递归查找所有名为 mmexpt 的目录（可能多个账号）。
/// 对容器根申请扩展后遍历整棵子树，不依赖对目录层级的任何假设。
/// diagnostic 输出容器浅层结构、遍历统计和名字带 expt 的条目，便于定位。
NSArray<NSString *> *WCExptDirectories(NSString *_Nullable *_Nullable diagnostic);

NS_ASSUME_NONNULL_END
