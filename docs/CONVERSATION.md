# 会话完整记录 · 微信 8.0.81 液态玻璃开关

日期：2026-12-05
环境：Windows（Git Bash）+ Python 3.13，逆向工具链为 `lief` / `capstone` / `numpy`
用户设备：iOS 27.2，未越狱，靠 AltStore / SideStore 侧载

---

## 一、需求演进

| 轮次 | 用户诉求 | 结论 |
|---|---|---|
| 1 | WCDuoStyle 有没有通过沙盒漏洞、不用自签注入实现 ForceDuoApp 式操作？ | 没有。WCDuoStyle 是纯越狱插件，零沙盒调用 |
| 2 | 要用 ForceDuoApp 方式把微信 8.0.81 的 Duo 液态玻璃扩展到其余机型 | ForceDuoApp 原样无效，但 worse_query 能解锁数据层方案 |
| 3 | 修正 iOS 版本为 27.3 beta 2 及以下 | 确认 27.2，worse_query 可用 |
| 4 | 提供 IPA | 静态分析打通完整开关链路 |
| 5 | 三个硬骨头：第一点执行、第二点可完全退出、第三点读 Duo 竖屏策略 | 交付完整 Xcode 工程 |
| 6 | `isLargeNavigationItem` 改不了是什么意思？ | 已澄清：纯硬件机型判断，且对目标无影响 |
| 7 | 怎么把项目转移到 Mac | 打包 + git 双路径 |
| 8 | 还需要所有对话和记忆 | 本文档 |

---

## 二、第 1 轮：WCDuoStyle 是否用了沙盒漏洞

**用户问**：仔细阅读 WCDuoStyle 的实现逻辑，有没有通过沙盒漏洞，在不用自签注入插件的情况下，实现类似 ForceDuoApp 的操作？

**我的回答**：没有。

### WCDuoStyle 证据（`5hux1n/WCDuoStyle` v1.3.0，单 commit）

- `Makefile`：`THEOS` + `tweak.mk`，`INSTALL_TARGET_PROCESSES = WeChat`，产出 roothide/rootless/rootful `.deb`
- `WCDuoStyle.plist`：`Filter = { Bundles = ("com.tencent.xin"); }`
- `RuntimeHook.h:27`：`dlsym(RTLD_DEFAULT, "MSHookMessageEx")`，拿不到才退回 `method_setImplementation`
- `Tweak.m` 末尾：`__attribute__((constructor))` + `if (strcmp(getprogname(), "WeChat")) return;`
- **全仓扫描 0 处** 文件 IO / `container_query` / `sandbox_extension` / `SecTask` / `xpc` / 符号链接调用

它做的事全是替换微信类的方法实现（`WCUIConfig.isLiquidGlassRedesignEnabled` / `isLargeNavigationItem` /
`isCustomTabBarEnabled` 强行返回 YES，`WCLiquidGlassRedesignState.enabled`、
`FTSWebSearchMgr.isDuoNewStyleEnabled`、`MMTabBar`、`MMNavigationBarSoftEdgeEffectView`、
`BizLiquidGlassBGView`、`WCGlassEffectFallbackContainerView`、`UiUtil.statusBarHeight:`、
`MMUIViewController.getSafeTopInset` 等约 40 处），以及 `UIView` 的
`glassEffectViewWithContentView:style:cornerRadius:tintColor:interactive:` 玻璃工厂
（iOS 26+ 用原生 `UIGlassEffect`，低版本自绘 `WCDFauxGlassView` 仿玻璃）。

### ForceDuoApp 机制（`34306/ForceDuoApp`）

`worse_query.m`（forcequitOS，GPL-3.0）：
1. 把自己 App Group 容器的 `Library/Caches` 删掉，换成指向任意目标路径的符号链接
2. `container_query_create` + `set_class(7)` + `set_part(3)` 向 containermanagerd 发查询
3. 因 Caches 是符号链接，守护进程解析出的容器路径落到目标路径
4. `container_copy_sandbox_token` → 内核为该路径签发 sandbox extension
5. `sandbox_extension_consume` → 本进程拿到对该路径的读写权限

`FDEngine.m`：拿权限后改 lsd 的 `com.apple.LaunchServices-*-v2.csstore`，
解析 CoreServicesStore v2（`bdsl\x02` 魔数、哈希表、592/604 字节 Bundle 记录布局），
把选定 App 记录的 24 字节 SDK 三元组改成 27.1.0，用 `_CSStoreCreateWithURL` 报错里的
`CalculatedChecksum` 重算 offset 6 的 uint16 校验和，`pwrite` 原地写 + `fsync` + 回读校验 + 失败回滚。

**关键区分**：沙盒逃逸只给「本进程对某路径的文件读写」，不会让微信进程加载你的代码。

---

## 三、第 2 轮：ForceDuoApp 方式对微信无效

**用户问**：我现在需要用 ForceDuoApp 方式，实现最新微信 8.0.81 只适配 iPhone Duo 的液态玻璃界面扩展到其余机型。

**我的回答**：ForceDuoApp 那套（改 csstore 的 SDK 三元组）对这个目标**完全无效**，两条硬证据：

### 证据 1：微信 8.0.81 已经是 iOS 27.1 SDK 编译的

爱范儿解包确认：微信 8.0.81（构建号 8.0.81.35）的 `Info.plist` 里 `DTSDKName` 和主程序
Mach-O 的 `LC_BUILD_VERSION` 都指向 **iphoneos27.1**。而 ForceDuoApp 的
`SDKVersion.target` 正好是 `27.1.0` —— csstore 里微信那条记录本来就是 27.1.0，
`applyVersions` 会直接判定「没有需要写入的变更」然后返回。

本次 IPA 实测：`DTSDKName = 'iphoneos27.1'`，`DTPlatformVersion = '27.1'`，
`CFBundleVersion = '8.0.81.35'`，`LC_BUILD_VERSION` platform=2 minos=15.0.0 sdk=27.1.0。

### 证据 2：那个字段不控制微信自己的液态玻璃

csstore 的 SDK 三元组是给**系统**看的：决定 iPhone Duo 展开后 App 是居中留黑边（≤26 SDK）、
避开右侧状态栏（27.0 SDK）、还是边到边 + 标签栏竖排（27.1 SDK）。
它是「系统怎么摆这个 App」，不是「App 自己画什么 UI」。

同一版本装在直板 iPhone Pro 上界面没有变化（爱范儿实测），说明微信内部有设备/灰度判断。

### 官方开关存在但是灰度的

微信其实有开关：设置 → 通用 → 界面与动画设置 → 开启液态玻璃效果。
但它是账号灰度推送的，没被灰度到的账号连这个子菜单都不会出现。

### 三条真正可行的路径

| 路径 | 做法 | 代价 |
|---|---|---|
| A. 注入（WCDuoStyle 现成） | 越狱装 `.deb`；或 TrollStore / 自签重打包塞 dylib | 可靠完整；但重签微信破坏 APNs 推送、证书 7 天过期、完整性校验和封号风险 |
| B. 数据层（沙盒逃逸改微信容器内配置） | 用 worse_query 拿微信 Data Container 写权限，改本地缓存的灰度/AB 配置 | 不动签名、不注入；但取决于微信开关是否读本地可写数据 |
| C. 等灰度 | 等账号被推送 | 零风险但不可控 |

---

## 四、第 3 轮：iOS 版本确认

用户先说 27.3 beta 2 及以上，后修正为「27.3 beta 2 及以下」，最终确认 **iOS 27.2**。

边界：README 写明 worse_query 在 **27.3 beta 2** 被修补。

- 27.3 beta 1 及以下（含 27.2.1）→ 漏洞可用
- 27.3 beta 2 及以上 → 已修补

**27.2 → worse_query 可用，数据层路径成立。**

同时说明：就算漏洞可用，ForceDuoApp 原样也帮不上（见上）。但 worse_query 能解锁一条更干净的路：

| | 备份修改法 | worse_query 直读直写 |
|---|---|---|
| 需要整机备份/还原 | 是，很慢且有风险 | 否 |
| 能实时读写微信容器 | 否 | 是 |
| 需要漏洞 | 否 | 是（27.3b1 及以下） |

---

## 五、第 4 轮：IPA 静态分析（核心）

用户提供 `WeChat_8.0.81.ipa`（404MB，主程序 528MB）。

### 环境搭建

Windows 上没有任何逆向工具，装了 `lief` / `capstone` / `numpy`，自写两个模块：

- **`wc_objc.py`** —— ObjC 元数据解析。关键难点：chained fixups 的指针编码是
  `BASE + (raw & 0xFFFFFFFFF)`（低 36 位是相对 image base 的偏移），`BASE = 0x100000000`。
  处理了 `__objc_classlist` / `__objc_methlist`（新版 relative 方法列表，`entsize_and_flags & 0x80000000`）/
  `__objc_selrefs` / `__objc_classrefs` / metaclass。
- **`wc_dis.py`** —— 带注解的 ARM64 反汇编器。自动解析 `adrp`+`add`/`ldr` 得到的地址
  （cfstring / selref / classref / `__got` 符号），并解析 `__stubs` / `__objc_stubs`。
  另解析 LC_DYLD_CHAINED_FIXUPS 的 imports/symbols 表（697,707 个槽位）以还原外部符号名。

踩过的坑：
- `class_t` 的 `bits` 在 **offset 32**（`isa` 8 + `superclass` 8 + `cache` 16），不是 24
- capstone 的 `adrp` 操作数**已经是绝对页地址**，不要再加 `PC & ~0xFFF`
- chained fixups 的 `segment_offset` 要加 `BASE` 才是 VM 地址

### 关键前提：二进制已脱壳

```
LC_ENCRYPTION_INFO_64: cryptoff=0x8000 cryptsize=0x1c8c4000 cryptid=0
```

`cryptid=0` → 未加密，静态分析可行。（App Store 原始包是 `cryptid=1`，无法静态分析。）

### 完整开关链路（全部反汇编验证）

```
+[WCUIConfig isLiquidGlassRedesignEnabled] @0x1159ced78
  = [DeviceInfo isiPhoneDuo]  ||  [[WCLiquidGlassRedesignState sharedState] enabled]

-[WCLiquidGlassRedesignState enabled] @0x1159cec6c
  ldrb w8, [x0, #8]          ← 内存 ivar

+[WCUIConfig updateLiquidGlassRedesignForAccountLogin:] @0x1159cee68
  if (isiPhoneDuo) return
  if (!isiOS26plus) return
  state = [WCLiquidGlassRedesignState sharedState]
  if (arg == YES && ![state initialized]) {
      [state setInitialized:YES]
      [state setEnabled:[[WCExpt externalIMP] getExpt:@"clicfg_ios26_redesign_enabled" withBoolDef:NO]]
  }
  调用点仅 2 处：
    -[CAppViewControllerManager openMainFrameFirstStep:]     传 YES（每次冷启动）
    -[MicroMessengerAppDelegate closeMainFrameWithoutReset]  传 NO

[WCExpt externalIMP] @0x1157cb774
  → NSClassFromString(@"WCSDKAdapter") → respondsToSelector:@"setup" → performSelector:@"setup"

[WCSDKAdapter getExpt:withBoolDef:] @0x10a597268
  → [[[MMContext currentContext] getService:[ExptService class]] getExpt:key withBoolDef:def]

[ExptService getExpt:withBoolDef:] @0x101541338
  s = [self getExpt:key withDef:@""]      ← 默认值是空字符串
  return s ? (s.intValue != 0) : def

[ExptService getExpt:withDef:] @0x1015415f0
  → [self getStringExpt:key]，nil 则返回 def

[ExptService getStringExpt:] @0x101541a0c
  → [self getStringExpt:key andNeedReport:YES]

[ExptService getStringExpt:andNeedReport:] @0x101541e98
  if ([self isUseExptV2Logic]) → getStringExptV2:andNeedReport:
  else: [self tryToLoadExpt] → [self getAppExpt:key] → [item exptArgs]

[ExptService getAppExpt:] @0x101547820
  [self tryToLoadAppExpt] → [self checkToGetSvrAppExpt]
  x = [self exptAppKeyMap] objectForKey:key
  if (x.length) → [self exptAppItemMap] ...

[ExptService tryToLoadExpt] @0x101543578
  [PBCoder decodeContainerOfClass:NSDictionary withValueClass:MMExptItem fromFile:<mmexptPath:@"exptitem.cache">] → exptItemMap
  [PBCoder decodeContainerOfClass:NSDictionary withValueClass:NSString  fromFile:<mmExptPath:@"exptkey.cache">]  → exptKeyMap

[ExptService tryToLoadAppExpt] @0x101546b4c  → exptAppItemMap / exptAppKeyMap
```

### 存储路径（已确认）

```
[CUtility GetLibraryCachePath] @0x1157b6c54
  = NSSearchPathForDirectoriesInDomains(NSCachesDirectory=5, NSUserDomainMask=1, YES)[0]
  = <Data 容器>/Library/Caches

[CUtility GetPathOfCacheLocalUsrDir] @0x1157b18e8
  = [NSString stringWithFormat:@"%@/%@", GetLibraryCachePath, GetMd5StrOfLocalUsr]

-[ExptService mmExptPath:] @0x101545ffc
  = [NSString stringWithFormat:@"%@/%@/%@", GetPathOfCacheLocalUsrDir, @"mmexpt", 文件名]

最终：<微信 Data 容器>/Library/Caches/<MD5(用户名)>/mmexpt/
```

目录下的文件（从 `__cstring` 扫出）：

| 文件 | 内容 | 作用 |
|---|---|---|
| `exptappkey.cache` | `NSDictionary<NSString, NSString>` key→exptId | **优先路径** |
| `exptappitem.cache` | `NSDictionary<NSString, MMExptItem>` | 值在 `exptArgs` |
| `exptkey.cache` / `exptitem.cache` | 同结构 | 回退路径 |
| `lastGetExptTime.lst` / `getExptInterval.lst` | 同步时间/间隔 | |
| `chatmute.db` / `chatmuteitem.cache` | 静音相关 | |

### PBCoder = protobuf 线格式

```
+[PBCoder encodeObject:toFile:] @0x1165032c0
  data = [PBCoder encodeDataWithObject:obj] → [data writeToFile:path atomically:YES]
  ← 文件没有额外帧头，整个文件就是编码数据

+[PBCoder encodeDataWithObject:] @0x116502f20
  → [[PBCoder alloc] initForWritingWithTarget:obj] → [coder getEncodeDataWithForceWriteSize:NO]

+[PBCoder decodeOneValueOfCType:] @0x1165034e0
  底层调用 CodedInputData::readFixed64 / readSFixed64  ← protobuf 线格式
```

**结论：用通用 protobuf 解析器即可，不必复刻微信的编码器。**

### 服务端同步行为

- `-[ExptService asyncGotSvrExptList:deleteExptIds:andExptFlag:andAppIdList:]` @0x101544578
  在 +0x1398 处对 `exptKeyMap` 用 **`addEntriesFromDictionary:` 合并**（不是替换），
  然后调 `tryToSaveExpt` → 注入的 key 不会被常规同步抹掉
- `-[ExptService checkNeedDelAllExpt:]` @0x101545f18 在 flag==1 时
  对 `exptItemMap` / `exptKeyMap` 调 **`removeAllObjects` 全清**
- 改文件时微信必须完全退出，否则 `tryToSaveExpt` 会用内存里的 map 覆盖

### 其它已确认的判断

```
+[WCUIConfig isLargeNavigationItem] @0x1159cedf8  = [DeviceInfo isiPhoneDuo]
+[WCUIConfig isCustomTabBarEnabled] @0x1159cee0c  = [DeviceInfo isiOS26plus]
+[WCUIConfig isCustomNavigationBarEnabled] @0x1159cee20 = isiOS26plus && !isLiquidGlassRedesignEnabled
+[WCUIConfig supportVerticalBar] @0x1159ced20    = [DeviceInfo isiPhoneDuo]
+[WCUIConfig supportPhoneLandscapeUI] @0x1159ced0c = [DeviceInfo isiPhoneDuo]
+[WCUIConfig usesFixedStatusBarLayout] @0x1159cecf8 = [DeviceInfo isiPhoneDuo]
+[WCUIConfig isHorizontalSafeAreaWrappingEnabled] @0x1159cecec = supportHorizontalSafeArea
+[WCUIConfig supportHorizontalSafeArea] @0x1159cec90  读 __bss 0x120364a60（dispatch_once 懒初始化）
+[WCUIConfig supportForcedOrientation] @0x1159ced34  = isiPhone && !isiPhoneDuo

+[DeviceInfo isiPhoneDuo] @0x1157de93c
  读 __bss 缓存 0x120362dc8；懒初始化 @0x1157de96c：
  [[UIDevice currentDevice] platform] hasPrefix:@"iPhone19,4"
  ← 纯硬件机型字符串判断，无任何数据入口

+[DeviceInfo isiOS26plus] @0x1157df004
  调 0x1157ded5c 取版本号（double），与 __const 常量比较，cset gt

+[FTSWebSearchMgr isDuoNewStyleExperimentOn] @0x101763080
  = [[[MMContext currentContext] getService:[ExptService class]]
       getExpt:@"clicfg_ios_websearch_duo_new_style" withBoolDef:YES]
+[FTSWebSearchMgr isDuoNewStyleEnabled] @0x101763124
  = [WCUIConfig supportPhoneLandscapeUI] ? [self isDuoNewStyleExperimentOn] : NO
```

### 结论

**数据层方案可行，不需要注入、不需要重签。** 微信的液态玻璃开关是纯数据驱动的，
值存在本地文件里。直板机走的是实验开关分支（`isiPhoneDuo` 只是 OR 的一个分支）。

---

## 六、第 5 轮：三个硬骨头

**用户要求**：
1. 第一点（PBCoder）执行
2. 第二点（服务端同步）可以完全退出微信
3. 第三点读 iPhone Duo 内屏竖立方向时微信的策略
4. 有 Mac，要完整工程源码

### 第三点：不需要额外处理

`-[WCTabBarController tabBarLayoutMode]` @0x115817028：

```objc
if (![WCUIConfig supportVerticalBar])           return;  // = [DeviceInfo isiPhoneDuo]
if (![WCUIConfig isLiquidGlassRedesignEnabled]) return;
screen = [x20 screen];  if (!screen) return;
host = [x21 tabBarHostView];
if (host != x19) { mode = 2 }
else {
    hsc = [UiUtil windowHorizontalSizeClassForView:x19]
    if (hsc == 2 /*Regular*/) {
        vsc = [UiUtil windowVerticalSizeClassForView:x19]
        if (vsc == 2) return;   // 底部横排
    }
    ...
    [screen effectiveGeometry]
}
```

**直板机上 `supportVerticalBar` 是 NO，第一行就 return 底部横排** ——
正好是「iPhone Duo 内屏竖立」那套布局。所以打开实验开关后布局自动就是直板机形态，
用户担心的错位问题不存在。

`-[MMTabBarBaseViewController updateVerticalBar]` @0x1049ee760 同样以 `supportVerticalBar` 把门。

### 交付的工程 `WCDuoGlass/`（2123 行）

```
WCDuoGlass/
├── project.yml                  XcodeGen 配置
├── WCDuoGlass.entitlements      App Group
├── .gitignore  .gitattributes
├── README.md
└── Sources/
    ├── Bridge.h
    ├── worse_query.{h,m}        GPL-3.0，原样引用 forcequitOS
    ├── WCSandbox.{h,m}          沙盒扩展 + 微信容器定位
    ├── PBWire.{h,m}             通用 protobuf 解析/导出/改写
    ├── ExptStore.{h,m}          mmexpt 读写/扫描/改写/备份/还原
    ├── App.swift
    ├── AppModel.swift           @Observable 状态
    └── ContentView.swift        SwiftUI，3 个 Tab
```

关键设计：

**`WCSandbox`**
- App Group 选取：优先含 `wcduoglass` 的组，其次任意可用组（侧载工具会改名）
- `WCGrantAccess`：std/alt 双 flag 尝试，用 `open()` + `errno == EPERM` 校验 token 是否真生效
- 微信容器定位：**不硬编码 container class**，逐个探测 class 1..16，
  接受 `/private/var/mobile/Containers/Data/Application/` 前缀的路径

**`PBWire`**
- 无 schema 的 protobuf 展平解析（`PBFlatten`），递归尝试把 bytes payload 当嵌套消息，失败回滚
- 文本反查、值候选识别（同父节点、位于 key 之后、长度 1~32、数字或布尔字面量）
- **等长原地改写** `PBPatchInPlace`：只换字节，不动任何长度前缀
- **变长重编码 + 往返校验闸门** `PBReserialize`：先用未改动的树重序列化，
  必须与原文**逐字节一致**才允许改写，否则返回 nil 拒绝

**`ExptStore`**
- 每次操作先为 mmexpt 目录申请扩展，结束即释放；文件用 `openat(dirfd, name, ...)`
- 改写流程：读原文件 → 备份到 `Documents/Backups/<时间戳>/`（最多留 10 份）→
  生成新内容 → **写前自检**（新内容里能读到目标值）→ 写 → **写后回读比对** →
  不一致则自动从备份还原

**UI**：SwiftUI + TabView（诊断 / 开关 / 备份），语义化字体与颜色，
交互元素带 `accessibilityLabel`，8pt 间距。

### 已知限制

- **只支持改写已存在的 key**。key 不在本地缓存里时无法插入（需完整 PBCoder 容器编码器）
- `isLargeNavigationItem` 改不了（纯 `isiPhoneDuo`）
- `clicfg_ios_websearch_duo_new_style` 在直板机大概率无效（要求 `supportPhoneLandscapeUI`）
- 依赖 worse_query，仅 iOS 27.3 beta 1 及以下

---

## 七、第 6 轮：isLargeNavigationItem 是什么意思

**用户问**：另外 `isLargeNavigationItem` 改不了（纯 `isiPhoneDuo`，无数据入口），这是 WCDuoStyle hook 的那一项，直板机上做不到。这是什么意思？

**我的回答**：

### 它是什么

控制**导航栏按钮按「Duo 大号布局」排布**。全二进制只有 4 个调用点：

| 调用方 | 作用 |
|---|---|
| `+[MMUIViewController navigationBarEffectiveItemWidthForView:]` | 导航栏按钮宽度 |
| `+[MMUICommonUtil navigationBarButtonWithImageSource:target:action:style:accessibility:color:]` | 导航栏按钮创建 |
| `-[MMLiteAppViewController duoButtonWithIcon:ownColor:color:action:]` | 小程序 Duo 按钮 |
| `-[MultiTalkMainViewController setupOperateNavigationItemsIfNeeded]` | 语音通话导航项 |

四个全是导航栏按钮的尺寸和位置，**跟玻璃材质没关系**。

### 为什么改不了

```
+[WCUIConfig isLargeNavigationItem] @0x1159cedf8
  └─ 尾调用 [DeviceInfo isiPhoneDuo]
       └─ @0x1157de93c  读 __bss 缓存字节 0x120362dc8
            └─ 懒初始化 @0x1157de96c：
                 [[UIDevice currentDevice] platform] hasPrefix:@"iPhone19,4"
```

`UIDevice.platform` 就是 `hw.machine`。链路上没有实验开关、没有配置文件、没有数据库、没有 MMKV，
它直接问系统「你是什么机型」。数据层找不到切入点，唯一能改它的办法是在微信进程里替换方法 = 注入。
WCDuoStyle 用的正是 `WCDHookReturnYES`。

### 但对目标基本没影响

1. **它不管玻璃**。管玻璃的是 `isLiquidGlassRedesignEnabled`，那个是数据驱动的，能改。
2. **直板机上保持 NO 反而是对的**。这个开关是为 Duo 的侧边状态栏区域设计的按钮布局；
   直板机没有那块区域，用标准 iPhone 导航栏布局才正确。WCDuoStyle 强行打开它是因为它要在 Duo 上做统一观感。

结论：先不用管。改完实验开关冷启动微信看效果。

---

## 八、第 7 轮：转移到 Mac

已交付两条路径：

**路径 A（推荐）**：`WCDuoGlass-transfer.tar.gz`（37KB）→ 传到 Mac → 双击解压 →
`brew install xcodegen` → 改 `project.yml` 的 `DEVELOPMENT_TEAM` → `xcodegen generate` → `open`

**路径 B（git）**：`WCDuoGlass/` 已 `git init` 并暂存 16 个文件（未提交，因本机未配 git 身份），
用户自行 `git config user.name/email` → `commit` → `push` → Mac `clone`

已处理：
- 加 `.gitattributes` 强制 `eol=lf`，避免 Windows 的 CRLF 污染（抽查 CR 数 = 0）
- 加 `.gitignore` 排除 `WCDuoGlass.xcodeproj/`（XcodeGen 生成物）、`build/`、`*.ipa` 等

不用传：`WeChat_8.0.81.ipa`（404MB）、`ipa_x/`（528MB）、`method_table.json`（57MB 缓存）、
`WCDuoStyle/` `ForceDuoApp/`（GitHub 上有）

---

## 九、待验证 / 未解决

1. **key 是否存在** —— 这是路径成立的前提。先只跑「扫描」，
   看 `clicfg_ios26_redesign_enabled` 在不在你账号的本地缓存里、当前值是什么。
   - 存在且值为 `"0"` → 基本就成功了
   - 不存在 → 需要补 PBCoder 容器插入能力（把「导出整个文件结构」的日志发回来，据实际 schema 再写）
2. **服务端同步覆盖** —— 常规同步是合并，不会抹掉；但 `checkNeedDelAllExpt:` 全清的情况要观察
3. **实际观感** —— 打开后界面是否正常，需要真机验证
4. **编译** —— 工程未在 Mac 上编译过（Windows 环境无 Xcode），可能有需要修的小问题

---

## 十、术语与坑速查

| 项 | 说明 |
|---|---|
| `cryptid` | 0 = 已脱壳可静态分析；1 = FairPlay 加密 |
| chained fixups 指针 | `VM = BASE + (raw & 0xFFFFFFFFF)`，`BASE = 0x100000000` |
| `class_t` 布局 | `isa` 0 / `superclass` 8 / `cache` 16（16字节）/ `bits` **32** |
| `class_ro_t` 布局 | `name` +24 / `baseMethods` +32 |
| relative method list | `entsize_and_flags & 0x80000000`，entry 12 字节，`imp = entry + 8 + imp_off` |
| capstone `adrp` | 操作数**已是绝对页地址**，不要再加 `PC & ~0xFFF` |
| `sandbox_extension` | 只给本进程路径读写，不会让别的进程加载代码 |
| App Group | 侧载工具会改名，代码里要动态选取而不是硬编码 |
| worse_query 边界 | iOS 27.3 beta 1 及以下可用，27.3 beta 2 已修补 |
