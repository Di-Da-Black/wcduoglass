//
//  WCSandbox.m
//

#import "WCSandbox.h"
#import "worse_query.h"

#include <dlfcn.h>
#include <xpc/xpc.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/fsgetpath.h>
#include <dirent.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <objc/message.h>
#include <objc/runtime.h>

static NSString *const kDefaultGroup = @"group.com.example.wcduoglass";

#pragma mark - Entitlements

static id WCCopyEntitlement(NSString *key) {
    void *security = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW);
    if (!security) return nil;
    typedef void *(*create_fn)(CFAllocatorRef);
    typedef CFTypeRef (*copy_fn)(void *, CFStringRef, CFErrorRef *);
    create_fn createTask = (create_fn)dlsym(security, "SecTaskCreateFromSelf");
    copy_fn copyValue = (copy_fn)dlsym(security, "SecTaskCopyValueForEntitlement");
    id value = nil;
    if (createTask && copyValue) {
        void *task = createTask(kCFAllocatorDefault);
        if (task) {
            CFTypeRef raw = copyValue(task, (__bridge CFStringRef)key, NULL);
            value = CFBridgingRelease(raw);
            CFRelease(task);
        }
    }
    dlclose(security);
    return value;
}

NSArray<NSString *> *WCEntitledAppGroups(void) {
    id value = WCCopyEntitlement(@"com.apple.security.application-groups");
    NSMutableArray<NSString *> *groups = [NSMutableArray array];
    if ([value isKindOfClass:NSString.class]) [groups addObject:value];
    if ([value isKindOfClass:NSArray.class]) {
        for (id item in value) {
            if ([item isKindOfClass:NSString.class]) [groups addObject:item];
        }
    }
    return groups;
}

NSString *WCResolvedAppGroup(void) {
    static NSString *resolved;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSMutableArray<NSString *> *ordered = [NSMutableArray array];
        NSArray<NSString *> *entitled = WCEntitledAppGroups();
        // 优先本工程自己的组（签名工具可能改名），其次任意可用组。
        for (NSString *g in entitled) {
            if ([g rangeOfString:@"wcduoglass" options:NSCaseInsensitiveSearch].location != NSNotFound) {
                [ordered addObject:g];
            }
        }
        for (NSString *g in entitled) {
            if (![ordered containsObject:g]) [ordered addObject:g];
        }
        if (![ordered containsObject:kDefaultGroup]) [ordered addObject:kDefaultGroup];
        NSFileManager *files = NSFileManager.defaultManager;
        for (NSString *g in ordered) {
            if ([files containerURLForSecurityApplicationGroupIdentifier:g]) {
                resolved = g;
                break;
            }
        }
    });
    return resolved;
}

#pragma mark - Grant

static NSString *WCDescribe(int64_t code) {
    switch (code) {
        case -1: return @"consume failed";
        case -2: return @"API missing";
        case -3: return @"query create failed";
        case -4: return @"symlink failed";
        case -5: return @"query rejected";
        case -6: return @"no token";
        case -8: return @"token does not open target";
        case -255: return @"target missing";
        default: return [NSString stringWithFormat:@"%lld", code];
    }
}

int64_t WCGrantAccess(NSString *path, NSString **method) {
    NSString *group = WCResolvedAppGroup();
    if (!group) {
        if (method) *method = @"no-app-group";
        return -1;
    }
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) != 0 && errno == ENOENT) {
        if (method) *method = WCDescribe(-255);
        return -1;
    }

    NSMutableArray<NSString *> *attempts = [NSMutableArray array];
    for (int pass = 0; pass < 2; ++pass) {
        BOOL alt = (pass == 1);
        int64_t handle = worse_query(path, group, alt, false);
        if (handle >= 0) {
            // 只有沙盒拒绝（EPERM）才说明 token 没生效；EACCES 是普通文件权限。
            int fd = open(path.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            if (fd >= 0) {
                close(fd);
                if (method) *method = alt ? @"alt flags" : @"std flags";
                return handle;
            }
            if (errno == EPERM) {
                worse_query_release(handle);
                handle = -8;
            } else {
                if (method) *method = alt ? @"alt flags" : @"std flags";
                return handle;
            }
        }
        [attempts addObject:[NSString stringWithFormat:@"%@: %@", alt ? @"alt" : @"std", WCDescribe(handle)]];
        if (handle == -2) break; // 系统不支持，换 flag 也没用
    }
    if (method) *method = [attempts componentsJoinedByString:@"; "];
    return -1;
}

void WCReleaseAccess(int64_t handle) {
    worse_query_release(handle);
}

#pragma mark - 微信容器定位

typedef void *(*q_create_fn)(void);
typedef void (*q_set_class_fn)(void *, uint64_t);
typedef void (*q_set_identifiers_fn)(void *, xpc_object_t);
typedef void (*q_set_flags_fn)(void *, uint64_t);
typedef void *(*q_get_one_fn)(void *);
typedef const char *(*q_obj_path_fn)(void *);
typedef void (*q_free_fn)(void *);

/// 用 fsgetpath 做 inode 反查，扫描出微信数据容器的 UUID。
///
/// APFS 的 inode 大致按创建顺序分配，微信的偏好设置 plist 和 mmexpt 缓存文件都是
/// 近期写过的，所以从当前 inode 高水位向下扫，很快就能撞到带 com.tencent.xin 的路径。
static NSString *WCInodeScanWeChatContainer(NSMutableString *log) {
    struct statfs volume;
    if (statfs(NSHomeDirectory().fileSystemRepresentation, &volume) != 0) {
        [log appendString:@"inode 扫描：statfs 失败\n"];
        return nil;
    }
    // 新建一个临时文件拿到当前 inode 高水位。
    uint64_t top = 0;
    NSString *probe = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    int fd = open(probe.fileSystemRepresentation, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0) top = st.st_ino;
        close(fd);
        unlink(probe.fileSystemRepresentation);
    }
    const uint64_t margin = 262144, fallbackTop = 40000000;
    uint64_t start = top ? top + margin : fallbackTop;

    char path[PATH_MAX];
    NSTimeInterval began = NSProcessInfo.processInfo.systemUptime;
    uint64_t scanned = 0, hits = 0;
    NSString *found = nil;

    for (uint64_t inode = start; inode >= 16; --inode) {
        if ((inode & 4095) == 0 && NSProcessInfo.processInfo.systemUptime - began > 25.0) break;
        scanned++;
        if (fsgetpath(path, sizeof(path), &volume.f_fsid, inode) <= 0) continue;
        if (!strstr(path, "Containers/Data/Application/")) continue;
        if (!strstr(path, "com.tencent.xin")) continue;
        hits++;
        NSString *full = [NSString stringWithUTF8String:path];
        if (!full.length) continue;
        if ([full hasPrefix:@"/var/"]) full = [@"/private" stringByAppendingString:full];
        NSArray<NSString *> *parts = [full componentsSeparatedByString:@"/"];
        NSUInteger idx = [parts indexOfObject:@"Application"];
        if (idx == NSNotFound || idx + 1 >= parts.count) continue;
        NSString *uuid = parts[idx + 1];
        if (![[NSUUID alloc] initWithUUIDString:uuid]) continue;
        NSString *container = [@"/private/var/mobile/Containers/Data/Application"
                               stringByAppendingPathComponent:uuid];
        [log appendFormat:@"inode %llu → %@\n  容器：%@\n", inode, full, container];
        found = container;
        break;
    }
    [log appendFormat:@"inode 扫描：从 %llu 向下扫 %llu 个 inode，命中微信路径 %llu 个，用时 %.2fs%@\n",
     start, scanned, hits, NSProcessInfo.processInfo.systemUptime - began,
     found ? @"" : @"（未找到）"];
    return found;
}

NSString *WCWeChatDataContainer(NSString **diagnostic) {
    NSMutableString *log = [NSMutableString string];
    // 方法 1：LaunchServices 的 LSApplicationProxy。container class 的编号在不同 iOS 版本
    // 上不保证一致，靠猜不可靠，优先用这个。
    dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_LAZY | RTLD_LOCAL);
    Class proxy = NSClassFromString(@"LSApplicationProxy");
    SEL proxySel = NSSelectorFromString(@"applicationProxyForIdentifier:");
    if (proxy && [proxy respondsToSelector:proxySel]) {
        id appProxy = ((id (*)(id, SEL, NSString *))objc_msgSend)(proxy, proxySel, @"com.tencent.xin");
        if (appProxy) {
            for (NSString *key in @[@"dataContainerURL", @"containerURL", @"bundleURL"]) {
                SEL getter = NSSelectorFromString(key);
                if (![appProxy respondsToSelector:getter]) {
                    [log appendFormat:@"LSApplicationProxy 无 %@ 属性\n", key];
                    continue;
                }
                id value = ((id (*)(id, SEL))objc_msgSend)(appProxy, getter);
                NSString *path = [value isKindOfClass:NSURL.class] ? ((NSURL *)value).path : nil;
                [log appendFormat:@"LSApplicationProxy.%@ = %@\n", key, path ?: @"(nil)"];
                if (path.length && [path hasPrefix:@"/private/var/mobile/Containers/Data/Application/"]) {
                    if (diagnostic) *diagnostic = log;
                    return path;
                }
            }
        } else {
            [log appendString:@"LSApplicationProxy 返回 nil —— 微信可能没有安装\n"];
        }
    } else {
        [log appendString:@"LSApplicationProxy 不可用\n"];
    }

    // 方法 2：container_query 逐个 class 探测（兜底）。
    void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW | RTLD_LOCAL);
    if (!mgr) {
        [log appendString:@"dlopen libsystem_containermanager 失败\n"];
        if (diagnostic) *diagnostic = log;
        return nil;
    }
    q_create_fn create = (q_create_fn)dlsym(mgr, "container_query_create");
    q_set_class_fn setClass = (q_set_class_fn)dlsym(mgr, "container_query_set_class");
    q_set_identifiers_fn setIdentifiers = (q_set_identifiers_fn)dlsym(mgr, "container_query_set_identifiers");
    q_set_flags_fn setFlags = (q_set_flags_fn)dlsym(mgr, "container_query_operation_set_flags");
    q_get_one_fn getOne = (q_get_one_fn)dlsym(mgr, "container_query_get_single_result");
    q_obj_path_fn getPath = (q_obj_path_fn)dlsym(mgr, "container_object_get_path");
    q_free_fn freeQuery = (q_free_fn)dlsym(mgr, "container_query_free");
    if (!create || !setClass || !setIdentifiers || !setFlags || !getOne || !getPath || !freeQuery) {
        dlclose(mgr);
        [log appendString:@"container_query 符号缺失\n"];
        if (diagnostic) *diagnostic = log;
        return nil;
    }

    NSString *found = nil;
    for (uint64_t cls = 0; cls <= 32 && !found; ++cls) {
        void *q = create();
        if (!q) continue;
        setClass(q, cls);
        setIdentifiers(q, xpc_string_create("com.tencent.xin"));
        setFlags(q, 0x100000000ULL); // metadata only，绝不创建
        void *obj = getOne(q);
        const char *raw = obj ? getPath(obj) : NULL;
        NSString *path = raw ? [NSString stringWithUTF8String:raw] : nil;
        freeQuery(q);
        if (!path.length) continue;
        if ([path hasPrefix:@"/var/"]) path = [@"/private" stringByAppendingString:path];
        [log appendFormat:@"container_query class %llu → %@\n", cls, path];
        if ([path hasPrefix:@"/private/var/mobile/Containers/Data/Application/"] ||
            [path hasPrefix:@"/private/var/containers/Data/Application/"]) {
            found = path;
        }
    }
    dlclose(mgr);
    if (!found) [log appendString:@"container_query 未命中，改用 inode 反查\n"];
    if (diagnostic) *diagnostic = log;
    if (found) return found;

    // 方法 3：inode 反查（ForceDuoApp 也用这招找 csstore）。
    NSString *scanned = WCInodeScanWeChatContainer(log);
    if (diagnostic) *diagnostic = log;
    return scanned;
}

#pragma mark - 递归查找 mmexpt

/// 递归遍历的状态。微信容器可能有几十 GB、几十万条目，所以要有预算和超时。
typedef struct {
    NSMutableArray<NSString *> *exptDirs;   ///< 名为 mmexpt 的目录（真正的目标）
    NSMutableArray<NSString *> *exptish;    ///< 名字里带 expt 的其它条目（诊断用）
    NSMutableString *tree;                  ///< 浅层结构文本（诊断用）
    NSUInteger treeLines;                   ///< 已写入 tree 的行数
    NSUInteger budget;                      ///< 还能访问多少个目录项
    NSUInteger visited;                     ///< 已访问的目录项
    NSUInteger dirs;                        ///< 已进入的目录数
    NSUInteger openFailed;                  ///< opendir 失败次数
    NSUInteger depthLimited;                ///< 因深度上限而没继续下钻的目录数
    NSTimeInterval deadline;                ///< 绝对超时点（systemUptime）
    BOOL timedOut;
    BOOL budgetHit;
} WCTreeScan;

static const NSUInteger kTreeLineLimit = 400;
static const int kMaxDepth = 8;

static BOOL WCNameHasExpt(NSString *name) {
    return [name rangeOfString:@"expt" options:NSCaseInsensitiveSearch].location != NSNotFound;
}

static void WCScanTree(WCTreeScan *s, NSString *dir, int depth) {
    if (s->timedOut || s->budgetHit) return;
    if (depth > kMaxDepth) { s->depthLimited++; return; }

    DIR *d = opendir(dir.fileSystemRepresentation);
    if (!d) {
        s->openFailed++;
        if (depth <= 1) {
            [s->tree appendFormat:@"%@⚠️ opendir 失败 errno=%d (%s)\n",
             [@"" stringByPaddingToLength:depth * 2 withString:@" " startingAtIndex:0],
             errno, strerror(errno)];
        }
        return;
    }
    s->dirs++;

    struct dirent *entry;
    while ((entry = readdir(d)) != NULL) {
        if (s->timedOut || s->budgetHit) break;
        const char *raw = entry->d_name;
        if (raw[0] == '.' && (raw[1] == '\0' || (raw[1] == '.' && raw[2] == '\0'))) continue;

        if (s->budget == 0) { s->budgetHit = YES; break; }
        s->budget--;
        s->visited++;
        if ((s->visited & 2047) == 0 &&
            NSProcessInfo.processInfo.systemUptime > s->deadline) {
            s->timedOut = YES;
            break;
        }

        NSString *name = [NSString stringWithUTF8String:raw];
        if (!name.length) continue;
        NSString *full = [dir stringByAppendingPathComponent:name];

        // d_type 在 APFS 上可用；DT_UNKNOWN 时退回 lstat。
        BOOL isDir = NO, isLink = NO;
        if (entry->d_type == DT_DIR) {
            isDir = YES;
        } else if (entry->d_type == DT_LNK) {
            isLink = YES;
        } else if (entry->d_type == DT_UNKNOWN) {
            struct stat st;
            if (lstat(full.fileSystemRepresentation, &st) == 0) {
                isDir = S_ISDIR(st.st_mode);
                isLink = S_ISLNK(st.st_mode);
            }
        }

        if (isDir && [name isEqualToString:@"mmexpt"]) {
            [s->exptDirs addObject:full];
            [s->tree appendFormat:@"%@★ %@  ← 实验目录\n",
             [@"" stringByPaddingToLength:depth * 2 withString:@" " startingAtIndex:0], name];
            s->treeLines++;
            continue; // 目标已找到，不再往下钻
        }

        if (WCNameHasExpt(name)) {
            [s->exptish addObject:full];
            if (s->exptish.count > 200) [s->exptish removeObjectAtIndex:0];
        }

        if (depth <= 2 && s->treeLines < kTreeLineLimit) {
            [s->tree appendFormat:@"%@%@%@\n",
             [@"" stringByPaddingToLength:depth * 2 withString:@" " startingAtIndex:0],
             name, isDir ? @"/" : (isLink ? @" →" : @"")];
            s->treeLines++;
        }

        if (isDir && !isLink) WCScanTree(s, full, depth + 1);
    }
    closedir(d);
}

NSArray<NSString *> *WCExptDirectories(NSString **diagnostic) {
    NSMutableString *log = [NSMutableString string];
    NSString *container = WCWeChatDataContainer(&log);
    if (!container) {
        if (diagnostic) *diagnostic = log;
        return @[];
    }

    // 对容器根申请扩展：实测 std flags 可以签发，扩展覆盖整棵子树，
    // 所以不需要再猜 mmexpt 到底在 Caches 还是 Documents、几层嵌套。
    NSString *method = nil;
    int64_t token = WCGrantAccess(container, &method);
    [log appendFormat:@"授权容器根 %@\n  → %@\n", container, method ?: @"(nil)"];
    if (token < 0) {
        if (diagnostic) *diagnostic = log;
        return @[];
    }

    WCTreeScan scan;
    scan.exptDirs = [NSMutableArray array];
    scan.exptish = [NSMutableArray array];
    scan.tree = [NSMutableString string];
    scan.treeLines = 0;
    scan.budget = 600000;
    scan.visited = 0;
    scan.dirs = 0;
    scan.openFailed = 0;
    scan.depthLimited = 0;
    scan.timedOut = NO;
    scan.budgetHit = NO;
    NSTimeInterval began = NSProcessInfo.processInfo.systemUptime;
    scan.deadline = began + 40.0;

    WCScanTree(&scan, container, 0);

    [log appendString:@"\n── 容器结构（深度 ≤ 2，最多 400 行）──\n"];
    [log appendString:scan.tree];
    if (scan.treeLines >= kTreeLineLimit) [log appendString:@"…（结构输出已达上限）\n"];

    [log appendFormat:@"\n── 遍历统计 ──\n"
                       @"访问条目 %lu，进入目录 %lu，opendir 失败 %lu，"
                       @"因深度上限未下钻 %lu\n用时 %.2fs%@%@\n",
     (unsigned long)scan.visited, (unsigned long)scan.dirs,
     (unsigned long)scan.openFailed, (unsigned long)scan.depthLimited,
     NSProcessInfo.processInfo.systemUptime - began,
     scan.timedOut ? @"（超时中止，结果可能不完整）" : @"",
     scan.budgetHit ? @"（条目预算用尽，结果可能不完整）" : @""];

    if (scan.exptish.count) {
        [log appendFormat:@"\n── 名字带 expt 的条目（%lu 个，最多列 40）──\n",
         (unsigned long)scan.exptish.count];
        NSUInteger shown = 0;
        for (NSString *path in scan.exptish) {
            if (shown++ >= 40) break;
            [log appendFormat:@"  %@\n", path];
        }
    }

    NSArray<NSString *> *result = [scan.exptDirs sortedArrayUsingSelector:@selector(compare:)];
    if (result.count) {
        [log appendFormat:@"\n── 命中 mmexpt（%lu 个）──\n", (unsigned long)result.count];
        for (NSString *path in result) [log appendFormat:@"  %@\n", path];
    } else {
        [log appendString:@"\n整棵容器树里没有名为 mmexpt 的目录。\n"];
        if (scan.exptish.count) {
            [log appendString:@"但存在名字带 expt 的条目（见上），实验数据可能换了目录名。\n"];
        } else {
            [log appendString:@"也没有任何名字带 expt 的条目：微信可能还没落盘实验缓存，"
                               @"或该账号的实验数据在别的位置。\n"];
        }
    }

    WCReleaseAccess(token);
    if (diagnostic) *diagnostic = log;
    return result;
}
