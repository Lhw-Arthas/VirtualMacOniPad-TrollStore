# 第四阶段 · iPadOS 16.2 独立版载荷输入

适用目标为 M1 iPad Pro、iPadOS 16.2（20C65）。[输入清单](phase4-payload.tsv) 是本轮选定的签名前输入方案。[依赖核验](phase4-dependencies.md) 记录原始来源和待验证项，[发布证据表](phase4-release.tsv) 保存上游路径、原始长度、SHA-256、UUID 和链接。清单覆盖 91 个附件成员的取舍和 15 个本地来源落点，共 106 行。73 个目标中有 58 个普通文件和 15 个相对链接。**五张应用图标已在仓库中，尚无完整输入目录。**

## 离线复验

从 `repo` 运行。只需 Python 标准库，脚本不联网，不写载荷，不执行输入中的程序。

```powershell
python -B -X utf8 VirtualMac/scripts/generate-xcode-project.py --check
python -B -X utf8 VirtualMac/scripts/validate-payload.py
python -B -X utf8 VirtualMac/scripts/test-payload.py -v
python -B -X utf8 VirtualMac/scripts/validate-standalone.py
```

- [校验器](../VirtualMac/scripts/validate-payload.py) 默认核对清单和生成工程。将证据表换行统一为 LF 后校验整表哈希，再按来源和工程规则推导应有行。缺行、重复、改来源、改目标、改链接、提升排除项、路径重叠和大小写冲突均失败。复用独立版的 OpenStep 解析器比对工程与生成器，另按下表逐库检查。独立版总检查也调用此入口，原工程、权限、恢复和内存检查仍保留。
- [合成测试](../VirtualMac/scripts/test-payload.py) 在内存中使用工程对象、路径、链接、不可运行的头字段、字节串和归档成员元数据。逐个移除 73 个目标，替换变体、兼容库、链接及路由，并检查通过样本。针对五库分别模拟缺目标、错源码、错架构、错安装名、缺桩或错桩、重复复制、同名预编译文件、错误重导出和旧库替换。模拟哈希只用于合成数据，校验器没有跳过正式哈希的参数。
- 默认检查还核对 [IOKit 依赖](phase4-dependencies.md#iokit-依赖清点与离线校验) 的[接口表](phase4-iokit.tsv)、两份宿主源码与两个目标的工程链接声明。实际 iPhoneOS SDK 和系统导出仍待验证。IOKit 系统框架不计入 73 个输入。
- 有真实本地附件时，可先按[依赖核验第 1 节](phase4-dependencies.md#1-可复核的发布来源)用 `audit-release-inputs.py` 只读核验原始 deb。该步骤允许在原包中看到被排除的文件和未改路由的客户端。

以后有单独的输入目录时可运行以下命令，路径替换为已有目录。

```powershell
python -B -X utf8 VirtualMac/scripts/validate-payload.py --inputs .\VirtualMac\build\standalone-inputs
```

该目录的根对应 `VirtualMac.app/`，只容纳表中 `app_path` 非 `-` 的 73 个目标，文件名大小写必须相同。路径不含 `Payload/VirtualMac.app/` 前缀。目录须包含五个恢复库在内的全部工程产品和新版 GuestTools。不要直接传入原始 deb 解包树、工程目录、带其他资源的完整 App 或重新签名的目录。当前工程已有的应用 Info.plist、启动画面、模板、安装器图、壁纸、开发者图片、语言、目录 JSON 和许可仍由原工程检查负责。目录扫描先检查文件类型和整棵目录的路径，再读取普通文件。拒绝多硬链接文件、链接父目录、未列目录和额外文件，逐字检查链接后仅在清单内解析。POSIX 系统另检查六个进程的执行位，Windows 无法证明目标机的执行权限。

## 逐项规则

TSV 的 `rule` 决定如何解释 `source`。对 `deb-*` 和 `exclude-*`，来源均为固定的 `VirtualMac_1.2.4.deb`（SHA-256 `d8765adda6257fa7712aeae126c7992c952f151519375b0224520ecfea50a078`）内的相对成员名，以完整 `deb_path` 关联证据。选中项须逐项核对，禁止整包或按目录递归纳入。其余行使用 Xcode 目标名或相对 repo 的源码路径。最后一列仅对选中的符号链接给出字面目标。

| 规则 | 行数 | 选择与限制 |
| --- | ---: | --- |
| `deb-file` | 34 | 选用已核验的 22D68 衍生框架、虚拟机固件、iOS 着色器、两项 XPC 的资源、MobileDevice 资源、crypto、ssl、TrustEvaluationAgent 等原件。保留 vmnet、Netrb 和两项弱加载图形库 MetalSerializer、VideoToolbox。只认表中目标对应的内容 |
| `deb-link` | 15 | Hypervisor、PVG、MetalSerializer、Virtualization 和 MobileDevice 各保留名称入口、Resources 和 Versions/Current。前两者走 Versions/Current，Current 只指向 A。保持 Versions/A 实体，拒绝绝对路径、回退、跨目录替代、循环及悬空链接 |
| `deb-xpc16` | 2 | VirtualMachine、Installation 仅选 `.ipados16`，分别落到无后缀的服务路径。对照 VZRuntimeEnvironment.h 和各自的进程权限配置 |
| `deb-vmm-plist` | 1 | 来源列指向 VMM 的上游 plist 证据。签名前位置只接受符合[独立版约定](#vmm-平台元数据)的 iPhoneOS 16.2 元数据，拒绝 MacOSX 原件 |
| `deb-reroute16` | 1 | MobileDevice 1857 只取 `.ipados16`，输入目录中必须已完成下述唯一路由改动 |
| `deb-icon` | 5 | 发布包原图已保存到仓库，由主应用工程逐张复制到根部。保留原来源和哈希，详见下表 |
| `xcode` | 14 | 13 个目标。主程序和三个 Install 进程使用 arm64，九个兼容库使用 arm64e。VZHostCompat 在根部和 Install 各一份且必须逐字节相同。五个恢复兼容库各有一个复制位置，详见下表 |
| `guest-tools` | 1 | 以 [GuestTools 输入约定](#新版-guesttools) 为准。来源是仓库内的脚本声明，唯一外部输入为 `GuestTools/VirtualMacGuestTools.tar.gz`。默认核源码和资源，有归档时另查 46 个成员及权限。尚无真实新版归档 |
| `exclude-rebuild` | 10 | 排除发布版九个兼容库和缺 Gamepad 的旧 GuestTools。覆盖五个在证据表中列为 restore 的旧库。Install 里的额外旧 VZHostCompat 另归旧部署项 |
| `exclude-alias` | 4 | 无后缀的两项 XPC、MobileDevice 和 InstallationCompat 仅供上游比对。即使字节相同也不作备选 |
| `exclude-legacy` | 6 | 排除 DiskImages2 的五项及 VideoToolboxParavirtualizationSupport 原件。16.2 上的系统依赖另验 |
| `exclude-network` | 6 | 三个网络共享进程和三库没有独立版位置、权限或生命周期方案。保留 vmnet 和 Netrb 不表示网络已可用 |
| `exclude-deployment` / `exclude-usbmuxd` | 6 / 1 | 排除两份 launchd 配置、旧小写 install 下四项和 Apple usbmuxd |

表外输入一律拒绝，包括 14/15 变体及兼容目录、LibCxx、旧 hook、带后缀的目标、EventTap、MobileDeviceUpdater.app、macOS 着色器、系统部署脚本、Henge 应用和固件整包。20C65 DSC 用于将来的 ABI 审计，20D67 不能代替。运行时由用户选的客户机镜像不随包提供。原生触控的 PVG 哈希不符，保留原有禁用和校验逻辑。

## VMM 平台元数据

普通启动与恢复共用 `payload/VirtualMachine.xpc/Contents/Info.plist`。上游 deb 成员名为 `var/root/VirtualMac/` 加该路径。[发布证据表第 88 行](phase4-release.tsv#L88) 保留原始 1,787 字节和 SHA-256 `901e322e8b3be395f0becaa76ceea561945cb86a76c4c20e86d056846c7c27ee`。该原件声明 `MacOSX` 和 `LSMinimumSystemVersion=13.2`，仅用于核验来源。签名前须在原位置提供一份调整过平台字段的 plist，原件留在输入目录外。最终字节的哈希待真实输入到位后另记。

| 独立版 VMM 字段 | 签名前要求 |
| --- | --- |
| `CFBundleExecutable` | 字符串 `com.apple.Virtualization.VirtualMachine`，对应同一 Contents 下的 `MacOS/com.apple.Virtualization.VirtualMachine`，无路径或变体后缀 |
| `CFBundleIdentifier` | 字符串 `com.apple.Virtualization.VirtualMachine`，大小写严格相同 |
| `CFBundleVersion` | 字符串 `104.7.1`，沿用服务版本 |
| `CFBundleSupportedPlatforms` | 数组且仅含字符串 `iPhoneOS` |
| `MinimumOSVersion` | 字符串 `16.2`，与主应用及工程部署目标一致。保留所选 Mach-O 自身的 iOS 平台 2 和 minOS 14.5 检查 |
| `LSMinimumSystemVersion` 及其变体 | 一律移除，包括按架构指定的 macOS 最低版本 |
| `DTPlatformName`、`DTPlatformVersion`、`DTSDKName` | 可省略。若保留，按本方案分别限定为 `iphoneos`、`16.2`、`iphoneos16.2` 或 `iphoneos16.2.internal` 中对应的字符串。无需补造工具链信息，实际 SDK 另验 |

除支持平台、两种最低版本键和上述三个可选 DT 键外，保留所有原有键和类型，包括 XPC 配置和麦克风用途说明。根必须是字典，拒绝重复键、表中字段的设备或平台限定覆盖以及残留的 macOS 声明。默认检查核对清单、[运行时路径](../VirtualMac/vz/host/VZRuntimeEnvironment.h)、[服务名称](../VirtualMac/vz/host/vzxpchook.m)、进程映射和主应用最低版本。合成测试用内存 XML 和二进制 plist 区分原件和最终输入，不生成实际载荷。

**Installation 单独保留原件。** `payload/Installation.xpc/Contents/Info.plist` 仍按 `deb-file` 核[第 82 行](phase4-release.tsv#L82)的 1,697 字节和 SHA-256 `cfedb1c7a8a348fef940b441bd2458b05a948ff11fd5038e19073fb2f0731638`，保持 `iPhoneOS`、`MinimumOSVersion=14.5`、`CFBundleVersion=104.7.1` 和独立的 `com.apple.Virtualization.Installation` 可执行文件。不要对两个 XPC 批量替换最低版本。

有现成文件后在 `repo` 运行下列只读命令，按实际路径替换示例。原件取自已按[依赖报告](phase4-dependencies.md#1-可复核的发布来源)核对的 deb。

```powershell
$source = '.\VirtualMac\build\upstream\VirtualMachine.xpc\Contents\Info.plist'
$inputs = '.\VirtualMac\build\standalone-inputs'
python -B -X utf8 VirtualMac/scripts/validate-payload.py --vmm-plist "$inputs\payload\VirtualMachine.xpc\Contents\Info.plist" --vmm-source $source
python -B -X utf8 VirtualMac/scripts/validate-payload.py --inputs $inputs --vmm-source $source
```

`--vmm-plist`、`--inputs` 和 `--guest-archive` 三选一。前两种都拒绝上游原件及不符合约定的元数据。加 `--vmm-source` 时还核原件长度、哈希、平台和最低版本，并逐项比较其余字段，允许编码和键顺序不同。省略原件时只核最终字段，无法证明来源和其他字段完整性。当前没有真实 VMM 原件和调整后的文件，尚未验证系统加载或设备行为。

## 新版 GuestTools

[清单](phase4-payload.tsv) 中的 `guest-tools` 指向 [build-guest-tools.sh](../VirtualMac/scripts/build-guest-tools.sh)。脚本仅用于核对输入输出，不执行。默认输出位置为 `VirtualMac/build/guest-tools/VirtualMacGuestTools.tar.gz`。后续组装时只允许从受控构建取得一份新版归档，放到 **`VirtualMac.app/GuestTools/VirtualMacGuestTools.tar.gz`**。该文件计入 73 项输入一次。工程主目标编入一份 `VZGuestTools.m`，不再添加归档复制阶段或将 macOS 工具编入 iOS 目标。保留原六个 iOS 进程的权限映射。

[专项校验](../VirtualMac/scripts/validate-guest-tools.py) 由 `validate-payload.py` 和 `validate-standalone.py` 调用。默认只读核对脚本里的逻辑行、实际源码和资源、工程引用及 [VZGuestTools.m](../VirtualMac/vz/host/VZGuestTools.m) 的读取和安装路径。旧 [build-ipad-app.sh](../VirtualMac/scripts/build-ipad-app.sh) 的复制声明只作路径对照。脚本改写时需复核声明和检查规则。以后有独立的现成归档时可直接运行下列命令，或用 `--inputs` 在完整目录中执行同一检查。两项参数互斥。

```powershell
python -B -X utf8 VirtualMac/scripts/validate-payload.py --guest-archive .\VirtualMac\build\guest-tools\VirtualMacGuestTools.tar.gz
```

下表源码相对 `VirtualMac/`。归档以 `Library/` 为根，表中 `V` 代表 `Library/VirtualMac`，`C` 代表 `V/Virtual Mac Guest Tools.app/Contents`。目录名和文件名均区分大小写。

| 归档内相对路径 | 数量 | 输入及引用 |
| --- | ---: | --- |
| `C/MacOS/Virtual Mac Guest Tools` | 1 | [VirtualMacGuestToolsApp.m](../VirtualMac/vz/guest/VirtualMacGuestToolsApp.m)，macOS 12.0 的 arm64 与 x86_64。名称须与应用 plist 和 LaunchAgent 的唯一启动参数一致 |
| `C/Info.plist` | 1 | `vz/guest/VirtualMacGuestTools-Info.plist`，标识符 `com.mac.virtual.guest-tools`。脚本可替换短版本号，不能靠版本字符串区分新旧 |
| `C/Resources/VirtualMac.icns` | 1 | `assets/VirtualMacGuest.png`，与宿主应用图标分开。核对源图 SHA-256 和 plist 的 `CFBundleIconFile` |
| `C/Resources/Assets.car` | 1 | `assets/GuestToolsSymbols.xcassets` 的两个符号集及 `assets/icons/` 中的 `vm.laptopcomputer.svg` 和 `vm.laptopcomputer.badge.checkmark.svg`。核对目录说明、文件名、按 LF 归一的 SVG 哈希及客户机引用 |
| `C/Resources/<语言>.lproj/Localizable.strings` | 37 | 对应 `resources/Localizations/` 的全部 37 套语言，核对工程语言和客户机菜单文案。宿主用的 `InfoPlist.strings` 不进入归档 |
| `C/_CodeSignature/CodeResources` | 1 | 脚本声明签署客户机应用后产生的资源记录。存在性不能证明签名有效 |
| `V/OpenGLPVGCompat.dylib` | 1 | [OpenGL 辅助脚本](../VirtualMac/scripts/development/build-opengl-guest-compat.sh) 的 `vz/guest/OpenGLPVGCompat.m`，macOS 12.0 的 x86_64、arm64、arm64e |
| `V/Gamepad/VirtualMacGamepadReceiver` | 1 | [Gamepad 辅助脚本](../VirtualMac/scripts/development/build-guest-gamepad-probe.sh) 的 `vz/development/probes/gamepad_hid_probe.m`，macOS 13.0 arm64。中间产物 `guest-gamepad-probe`，仅客户机接收器使用 `GamepadHIDProbe.entitlements` 的虚拟 HID 布尔权限 |
| `V/Gamepad/Start VirtualMac Gamepad.command` | 1 | `vz/guest/` 的同名脚本。客户机菜单引用该绝对路径，命令调用同目录接收器，默认端口与接收器及宿主桥均为 25863 |
| `Library/LaunchAgents/com.mac.virtual.guest-tools.plist` | 1 | `vz/guest/` 的同名文件。核对 Label、Aqua 会话、RunAtLoad 和指向上述主程序的绝对路径 |

`--guest-archive` 和 `--inputs` 先拒绝[旧归档](phase4-release.tsv)的 SHA-256，再逐个读取 gzip tar 成员元数据，不落盘展开，不执行其中的程序。要求表中 46 个非空普通文件各出现一次。依据脚本及运行时的 `chmod 755`，独立版约定客户机主程序、OpenGL 库和两个 Gamepad 文件为 `0755`，其余文件为 `0644`。可省略父目录记录，若有则须为零长度、`0755` 且不重复。拒绝额外路径、别名、链接、稀疏文件和特殊类型。辅助脚本使用的 `opengl-renderer.c` 与 `gamepad_udp_sender.m` 须存在，其产物不能随包分发。

宿主从 `NSBundle.mainBundle.resourcePath` 下读取唯一归档，发送到客户机 `/tmp/VirtualMacGuestTools.tar.gz`。客户机展开到 `/tmp/VirtualMacGuestToolsPayload` 后复制应用、库、Gamepad 目录和 LaunchAgent。安装逻辑仍可能在手柄校验失败后移除 Gamepad，输入阶段必须提前拒绝缺件。旧路径清理命令不代表应包含旧文件。合成测试只用内存中的成员描述和替换数据，覆盖旧哈希、缺手柄的旧布局、逐项缺件、重复文件或目录、执行位、错误来源、资源、运行时引用和第二落点。尚未检查真实归档的文件内容、签名、切片、命令换行、安装或手柄通信。

## 五张应用图标

[图标目录](../VirtualMac/assets/AppIcons/) 保存 `VirtualMac_1.2.4.deb` 中 `var/jb/Applications/VirtualMac.app/` 下的五个同名普通文件。复取时先按[依赖核验第 1 节](phase4-dependencies.md#1-可复核的发布来源)核整包 SHA-256，再仅取清单中五个 `deb-icon` 成员，按[证据表第 2 至 6 行](phase4-release.tsv)比对长度和完整 SHA-256。保留原 PNG 字节，不运行旧脚本或重新缩放。日常生成和检查均离线进行。

| 文件名，与应用根目录落点相同 | 像素 | 字节 | `CFBundleIcons` | `CFBundleIcons~ipad` |
| --- | ---: | ---: | --- | --- |
| `AppIcon1024x1024.png` | 1024 × 1024 | 634032 | 无 | 无 |
| `AppIcon60x60@2x.png` | 120 × 120 | 8776 | `AppIcon60x60` | `AppIcon60x60` |
| `AppIcon60x60@3x.png` | 180 × 180 | 15757 | `AppIcon60x60` | `AppIcon60x60` |
| `AppIcon76x76@2x.png` | 152 × 152 | 11720 | 无 | `AppIcon76x76` |
| `AppIcon83.5x83.5@2x.png` | 167 × 167 | 13914 | 无 | `AppIcon83.5x83.5` |

[应用 plist](../VirtualMac/vz/host/VirtualMac-Info.plist) 的两组 `CFBundlePrimaryIcon → CFBundleIconFiles` 均使用不带倍率和扩展名的基名。60 点的两个倍率共用一项。1024 图仅复制，须与 [VirtualMac.png](../VirtualMac/assets/VirtualMac.png) 逐字节相同，原图不再另行复制。

[生成器](../VirtualMac/scripts/generate-xcode-project.py) 为主应用声明一个 `Copy app icons` 阶段，`dstSubfolderSpec = 1`，`dstPath` 为空。清单中这五行只用于核对，后续组装时不得从外部目录再覆盖一遍。默认校验检查目录中的五个普通文件、PNG 头、尺寸、长度、哈希、Debug 和 Release 的 plist 路径及两组引用，跨全部目标和构建阶段核对每张图的来源及唯一复制。可选 `--inputs` 对五图使用相同的 PNG 和哈希检查。合成反例覆盖缺图、错图、错误尺寸、大小写、改名、重复键、引用错配、重复复制和非根目录落点。实际产物字节和设备图标显示仍待验证。

## VZHostCompat 双落点与动态加载

[清单第 97、98 行](phase4-payload.tsv#L97) 均为 `xcode`，来源均为 VZHostCompat。两个位置各占 73 项输入中的一项。主应用直接依赖该工程目标，仅由主应用从同一个 `BUILT_PRODUCTS_DIR` 产品复制。两个位置都要求普通文件，大小写严格匹配，不能用别名、链接、预编译文件或额外的 `payload/bin` 副本替代。

| 相对 VirtualMac.app 的路径 | 加载进程 | 加载和符号查找约定 |
| --- | --- | --- |
| `VZHostCompat.dylib` | `VirtualMac` | 从主包按基名和扩展名查找，用库句柄查询 `vz_rebind_virtualization` 和 `vz_host_vm_started` |
| `Install/VZHostCompat.dylib` | `Install/install-macos` | 从应用根 `VZ_RUNTIME_ROOT` 拼接完整相对路径，用 `RTLD_DEFAULT` 查询 `vz_rebind_virtualization` |

[发布证据第 8 行](phase4-release.tsv#L8)的旧应用库为 `exclude-rebuild`，[第 17 行](phase4-release.tsv#L17)的旧小写 `install/` 库为 `exclude-deployment`。两者均为 93,936 字节，哈希和 UUID 不同。签名前必须使用同一份新产品。

默认入口和独立版总检查共用[校验器](../VirtualMac/scripts/validate-payload.py)。按[仓内证据](phase4-dependencies.md#vzhostcompat-双落点与动态加载离线校验)核对独占与共享源码、两个宿主和库的架构、安装名、链接参数、依赖与两处复制。按当前源码写法检查根目录传递、先库后框架的顺序、`RTLD_NOW | RTLD_GLOBAL`、查询句柄和失败处理，另核三份旧脚本的不同安装名。只对源码和脚本做文本匹配，不展开完整预处理条件。

```powershell
python -B -X utf8 VirtualMac/scripts/validate-payload.py
python -B -X utf8 VirtualMac/scripts/test-payload.py HostCompatTests -v
```

有完整目录时，`--inputs` 对两份文件分别检查 iOS 16.2、arm64e 动态库、UUID、`VZ_RUN_ROOT` 标记、唯一的 `LC_ID_DYLIB` 为 `@rpath/VZHostCompat.dylib` 且无重导出。排除旧哈希、旧 UUID 和旧部署路径，最后**直接逐字节比较两份文件**。两个 arm64 宿主分别检查表中对应的名称与查询字符串，拒绝对本库的普通、弱、延迟、重导出或向上加载依赖。字符串是签名前预期，无法据此证明实际加载或符号解析。

合成测试只使用内存数据，包括同长度、同 UUID、同安装名但相差一个字节的反例。当前没有真实新库或完整输入目录。`macos-26` 的链接结果及复制字节、20C65 的动态加载和真实运行均待验。

## Hypervisor 包内加载

[清单第 26 至 31 行](phase4-payload.tsv#L26)保留同一个 `payload/Frameworks/Hypervisor.framework/`，三个 `deb-file` 和三个 `deb-link`。文件大小、哈希、两个宿主的完整顺序和 DSC 例外见[依赖报告](phase4-dependencies.md#hypervisor-包内加载离线校验)。不增加工程产品、进程权限或输入。继续使用[第 58 行](phase4-payload.tsv#L58)的 Virtualization 和[第 90 行](phase4-payload.tsv#L90)的 VMM，后者只取 `.ipados16` 成员并去掉目标名后缀。

```powershell
python -B -X utf8 VirtualMac/scripts/validate-payload.py
python -B -X utf8 VirtualMac/scripts/test-payload.py HypervisorTests -v
```

默认入口和独立版总检查核对发布证据和来源、三个链接的字面值及解析结果、工程无额外提供方、两套加载数组和失败处理、框架及 VM 脚本的路径、16 版复制和 14 版特有改写。静态解析 DSC 脚本的文件查找及依赖、导入两处条件，不执行脚本或读取 DSC。检查按当前源码和脚本写法匹配，改写或调整语句顺序时需复核。

提供完整签名前目录后，`--inputs` 在原有长度、哈希、arm64e、UUID、平台 2、最低版本 14.5 和链式修正检查之外，按 Mach-O 命令类型核对下表。路径以字面值匹配，大小写严格一致。

| 相对应用根的文件 | Hypervisor 相关命令 | 唯一允许的名称 |
| --- | --- | --- |
| `payload/Frameworks/Hypervisor.framework/Versions/A/Hypervisor` | 唯一 `LC_ID_DYLIB`，禁止自加载 | `/System/Library/Frameworks/Hypervisor.framework/Hypervisor` |
| `payload/Frameworks/Virtualization.framework/Versions/A/Virtualization` | 一条普通强加载 `LC_LOAD_DYLIB` | `/System/Library/Frameworks/Hypervisor.framework/Hypervisor` |
| `payload/VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine` | 一条普通强加载 `LC_LOAD_DYLIB`，须解析到上表第一行 | `@loader_path/../../../Frameworks/Hypervisor.framework/Hypervisor` |

两个宿主分别应含 `Frameworks/Hypervisor.framework/Hypervisor` 和 `payload/Frameworks/Hypervisor.framework/Hypervisor` 路径字符串。两者及先加载的 VZHostCompat 均不得直接链接 Hypervisor 或 Virtualization。命令缺失、重复、名称偏移越界、无终止符、路径互换、旧路径、用弱加载、延迟加载、向上加载或重导出代替普通加载均失败。命令区外的同名字符串不能替代加载命令。

合成测试仅在内存中构造不可运行的头字段，并同步调整测试数据的长度和摘要以单独验证加载命令。上表是签名前要求。没有真实完整目录，未验证 20C65 的实际绑定、系统权限和运行结果。

## vmnet 与 Netrb 包内依赖

[第 61 行 vmnet](phase4-payload.tsv#L61) 和 [第 40 行 Netrb](phase4-payload.tsv#L40) 都是必选 `deb-file`。两者直接位于共享框架目录，各一个普通文件，不用 `Versions/A`、符号链接、XPC 私有目录副本或工程产品替代。[第 58 行 Virtualization](phase4-payload.tsv#L58) 仍从版本目录解析引用。[第 90 行 VMM](phase4-payload.tsv#L90) 仍用 `.ipados16` 来源和无后缀落点。总计 73 项输入，六条 `exclude-network` 规则不变。

默认入口与 `validate-standalone.py` 共用[校验器](../VirtualMac/scripts/validate-payload.py#L818)。按[发布记录和脚本对照](phase4-dependencies.md#vmnet-与-netrb-包内依赖离线校验)核对四个成员、工程无重复来源或提前链接、两套宿主数组和失败处理、两份提取脚本、弱加载列表、三个相对路径及其解析目标。只读旧脚本文本，按 LF 归一核 `uncache.py` 全文哈希。源码按当前写法检查，未展开完整预处理条件或执行脚本。

```powershell
python -B -X utf8 VirtualMac/scripts/validate-payload.py
python -B -X utf8 VirtualMac/scripts/test-payload.py VmnetTests HypervisorTests -v
python -B -X utf8 VirtualMac/scripts/validate-standalone.py
```

有完整签名前目录后，`--inputs` 在长度、哈希、arm64e、UUID、iOS 平台 2、最低版本 14.5 和链式修正检查之外，要求下表每项恰好一次。路径大小写和层级须逐字一致。两项安装名和三条加载类型均需用真实文件复核。

| 加载者或库 | Mach-O 命令 | 签名前预期名称 |
| --- | --- | --- |
| `payload/Frameworks/vmnet.framework/vmnet` | `LC_ID_DYLIB` | `/System/Library/Frameworks/vmnet.framework/vmnet` |
| `payload/Frameworks/Netrb.framework/Netrb` | `LC_ID_DYLIB` | `/System/Library/PrivateFrameworks/Netrb.framework/Netrb` |
| VMM → vmnet | `LC_LOAD_DYLIB` | `@loader_path/../../../Frameworks/vmnet.framework/vmnet` |
| Virtualization → vmnet | `LC_LOAD_WEAK_DYLIB` | `@loader_path/../../../vmnet.framework/vmnet` |
| vmnet → Netrb | `LC_LOAD_DYLIB` | `@loader_path/../Netrb.framework/Netrb` |

`VirtualMac` 必须在加载命令区外含完整的 `Frameworks/vmnet.framework/vmnet` 字符串。应用已经从 `payload` 目录开始拼接，不能再加 `payload/`、系统目录或 `@loader_path/` 前缀。`Install/install-macos` 和两处 VZHostCompat 均不得含 vmnet 或 Netrb 框架路径。主应用也不能另行预加载 Netrb。两个宿主及两份库均不得直接链接这两个框架。

合成测试在内存中构造不可运行的头字段，按样本更新长度和摘要，单独检验命令区边界、名称和类型。缺项、重复、路径互换、错误前缀、旧变体、自加载、反向依赖、强弱互换、延迟加载、向上加载和重导出替代均失败。现有记录和字符串检查无法证明 20C65 上的实际绑定或网络功能。

## PVG 与 MetalSerializer

[第 34 至 39 行](phase4-payload.tsv#L34)和[第 41 至 48 行](phase4-payload.tsv#L41)共八个 `deb-file`、六个 `deb-link`，全为必选。MetalSerializer 的三个普通文件为 `Versions/A/MetalSerializer` 和同版本 `Resources/` 下的 `Info.plist`、`version.plist`。两个框架各保留名称、Resources 和 Versions/Current 三个相对链接。仍为 73 项输入。工程不新增来源、链接参数、复制阶段或权限。

默认入口与 `validate-standalone.py` 共用[检查](../VirtualMac/scripts/validate-payload.py#L841)。依照[发布证据和弱化依据](phase4-dependencies.md#pvg-对-metalserializer-包内弱加载离线校验)核来源、角色、长度、哈希、UUID、链接字面值及解析结果。只读检查资源路径、提取与复制、iOS 弱化列表、PVG 改写、VMM 引用和旧包检查，区分 14/15 版兼容副本。脚本按当前逻辑行匹配，`uncache.py`、`stamp_ios.py`、`patch_macho_cstring.py` 按 LF 核全文哈希。未执行脚本或读取构建环境，脚本变更时需复核。

```powershell
python -B -X utf8 VirtualMac/scripts/validate-payload.py
python -B -X utf8 VirtualMac/scripts/test-payload.py MetalSerializerTests PVGTests VmnetTests HypervisorTests -v
python -B -X utf8 VirtualMac/scripts/validate-standalone.py
```

完整签名前目录的 `--inputs` 在原件长度、SHA-256、UUID、arm64e、平台 2、最低版本 14.5 及链式修正检查之外，要求两份映像均为动态库，并在[声明的命令区](../VirtualMac/scripts/validate-payload.py#L2139)逐字匹配下表，每项恰好一次。

| 相对 `payload/Frameworks/` 的文件 | 命令 | 签名前预期名称 |
| --- | --- | --- |
| `ParavirtualizedGraphics.framework/Versions/A/ParavirtualizedGraphics` | `LC_ID_DYLIB` | `/System/Library/Frameworks/ParavirtualizedGraphics.framework/ParavirtualizedGraphics` |
| 同一 PVG 实体 | `LC_LOAD_WEAK_DYLIB` | `@loader_path/../../../MetalSerializer.framework/MetalSerializer` |
| `MetalSerializer.framework/Versions/A/MetalSerializer` | `LC_ID_DYLIB` | `/System/Library/PrivateFrameworks/MetalSerializer.framework/MetalSerializer` |

从 PVG 实体目录解析相对名，经过 `MetalSerializer → Versions/Current/MetalSerializer` 和 `Versions/Current → A` 到表中第三行。拒绝系统绝对依赖、额外的 `Frameworks/`、绕过入口直接写版本目录、错大小写、旧变体、自加载和反向依赖。两个宿主及两份 VZHostCompat 不得直接加载 MetalSerializer。正常的系统 Metal 依赖单独处理。

[合成反例](../VirtualMac/scripts/test-payload.py#L1243)只改内存样本，更新模拟长度和摘要后再检查缺失、重复、越界、无终止符、错误路径、命令区外同名字符串、普通加载、重导出、延迟或向上加载替代。表中安装名和弱加载类型尚未用真实文件复核。20C65 的绑定和图形功能仍待实测。

## VMM 与 VideoToolbox

**第 49 行保留，第 50 行排除。** [发布记录](phase4-release.tsv#L49)的两个 UUID 分别标识 Ventura 的视频库和旧版支持副本。[清单](phase4-payload.tsv#L49)仅把 `payload/Frameworks/VideoToolbox.framework/VideoToolbox` 作为 `deb-file` 纳入 73 个输入，要求普通文件一份。`VideoToolboxParavirtualizationSupport` 的 `exclude-legacy` 行必须保留，应用落点和链接目标均为 `-`。不增加版本层、链接、XPC 私有副本、兼容目录或工程产品。

[第 90 行](phase4-payload.tsv#L90)的 VMM 只取 `.ipados16` 成员。`payload/VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine` 的文件名无后缀。第 89 行无后缀来源仍是 `exclude-alias`。入口与来源由清单区分，单看相同字节无法判断用了哪个 deb 成员。

```powershell
python -B -X utf8 VirtualMac/scripts/validate-payload.py
python -B -X utf8 VirtualMac/scripts/test-payload.py VideoToolboxTests -v
python -B -X utf8 VirtualMac/scripts/validate-standalone.py
```

两个默认入口共用[发布与工程检查](../VirtualMac/scripts/validate-payload.py#L877)和[旧脚本检查](../VirtualMac/scripts/validate-payload.py#L912)。按[依赖报告](phase4-dependencies.md#vmm-对-videotoolbox-包内弱加载离线校验)分别核提取来源、共享路径、16 版保存、旧版替换和强弱类型依据。只读匹配仓内逻辑行。视频提取脚本及 14 版专用补丁按 LF 核全文摘要，排版和注释变更也需复核。主应用、安装器及 VZHostCompat 未显式预加载视频框架。应用中的配置类名和开关字符串不算加载证据。

以后提供完整目录时，`--inputs` 保留发布原件的长度、SHA-256、UUID、arm64e、平台 2、最低版本 14.5 及链式修正检查。[命令检查](../VirtualMac/scripts/validate-payload.py#L2128)区分 VMM 可执行文件和 VideoToolbox 动态库，要求下表每项恰好一次，大小写和层级逐字匹配。

| 映像 | 命令 | 签名前预期名称 |
| --- | --- | --- |
| VMM | `LC_LOAD_WEAK_DYLIB` | `@loader_path/../../../Frameworks/VideoToolbox.framework/VideoToolbox` |
| VideoToolbox | `LC_ID_DYLIB` | `/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox` |
| VideoToolbox | `LC_LOAD_WEAK_DYLIB` | `/System/Library/PrivateFrameworks/VideoToolboxParavirtualizationSupport.framework/VideoToolboxParavirtualizationSupport` |

VMM 的相对名从 `Contents/MacOS/` 上溯三级到 `payload/`，必须解析到第 49 行。第二行是库自身的安装名，不能拿它替换第一行。第三行指向系统，拒绝 `@loader_path/../` 邻接副本。两个宿主和两份 VZHostCompat 还查直接链接及显式预加载路径。

[合成测试](../VirtualMac/scripts/test-payload.py#L1424)只在内存中构造不可执行的头字段，同步更新模拟长度和摘要。覆盖缺项、重复、错目录、系统与包内路径互换、旧版私有安装名、缺 `LC_REQ_DYLD`、普通加载、重导出、延迟或向上加载替代、越界、无终止符及命令区外同名字符串。以上约定尚无真实完整输入复核。20C65 的系统支持框架、实际加载与绑定、AVP 会话和加速效果仍待验证。

## NSViewShim 双宿主

`NSViewShim.m` 是 [VirtualMac 与 install-macos 共用的源码](phase4-dependencies.md#nsviewshim-双宿主离线校验)。签名前仍核 `VirtualMac` 和 `Install/install-macos` 两个现有可执行文件。没有单独的 shim 库、权限、头文件复制项或额外载荷。保留 [VZHostCompat 的双落点和动态加载](#vzhostcompat-双落点与动态加载)规则。清单仍有 73 个输入。

从 `repo` 运行下列只读检查。`validate-standalone.py` 也调用同一套规则。

```powershell
python -B -X utf8 VirtualMac/scripts/validate-payload.py
python -B -X utf8 VirtualMac/scripts/test-payload.py NSViewShimTests -v
```

- [校验器](../VirtualMac/scripts/validate-payload.py)沿工程构建阶段核唯一文件引用、两份宿主各编入一次、头文件只供导入、两套配置及框架普通链接。两个 arm64 宿主均声明 `-Wl,-export_dynamic`。只有主程序显式链接 QuartzCore 并使用 `dynamic_lookup`。旧链接命令按可执行文件输出区分，探针不能替代安装器。
- 对共享头和实现去除注释后按当前声明顺序核对代码，覆盖 `NSView : UIView`、层属性和手工内存管理、窗口回退和布局、`UIWindow (VZAppKitOcclusion)`、四个通知、两项 CGS 定义和帧请求开关。分别检查主程序准备与激活时的两次 `NO`、只插入显示层的路径，以及安装器在加载前打印父类和实例大小的调用。合成反例在内存中修改工程对象和源码，包含漏编、重复、跨目标、错误头路径、签名或实现错配、注释和日志替代、错误调用位置、弱链接或错参。
- 这是针对仓内写法的静态检查。重排方法或改写语句时需复核规则。检查不展开完整预处理条件，也不从 `--inputs` 的字符串推断类布局和绑定结果。`macos-26` 的 SDK、真实链接与导出，以及 20C65 上的类注册、ABI、显示和恢复仍待实测。

## LaunchServicesCompat 与 CoreServices

[清单第 99 行](phase4-payload.tsv#L99)指定工程产品 `payload/Frameworks/LaunchServicesCompat.dylib`。主应用直接依赖这个目标，只从工程产品复制一次。[第 32 行](phase4-payload.tsv#L32)继续排除[同路径的发布旧库](phase4-release.tsv#L32)。系统 CoreServices 和 SDK 桩不入包。总数仍为 73 项。

默认校验和独立版总检查按[依赖报告](phase4-dependencies.md#coreservices-框架重导出离线校验)核对四份源码的独占归属、关键头、本地 `_LSApplicationCheckIn` 定义、触控后端调用和 PVG 跟踪入口。检查 Debug 和 Release 的架构及安装名、五个普通框架引用、`dynamic_lookup` 和 CoreServices 重导出参数。旧 VM 脚本还显式普通链接 CoreServices，单独核对无后缀库的链接段和 VMM 路径改写。只按仓内写法匹配文本，不执行脚本或展开完整预处理条件。

```powershell
python -B -X utf8 VirtualMac/scripts/validate-payload.py
python -B -X utf8 VirtualMac/scripts/test-payload.py LaunchServicesTests -v
```

有完整目录时，`--inputs` 另核以下三处。VMM 保留 `.ipados16` 原件的哈希、UUID 和最低版本 14.5 检查。新库必须是 iOS 16.2 的 arm64e 动态库，保留 `VZ_RUN_ROOT` 和 `usb.sock` 标记，排除旧库哈希、UUID 和旧部署路径。

| 位置 | 签名前验收条件 |
| --- | --- |
| `payload/VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine` 的包内依赖 | `@loader_path/../../../Frameworks/LaunchServicesCompat.dylib` 恰好一次，解析至上述工程产品。与 MetalCompat 的相对依赖分别检查，实际加载类型待核 |
| LaunchServicesCompat 的 `LC_ID_DYLIB` | `@rpath/LaunchServicesCompat.dylib` |
| LaunchServicesCompat 的 `LC_REEXPORT_DYLIB` | 预期仅一条 `/System/Library/Frameworks/CoreServices.framework/CoreServices`。普通或弱加载不能代替。拒绝旧 macOS 的 `Versions/A` 路径、错库、重复和损坏命令 |

**系统框架的完整路径仍待实测。** 工程参数仅给出框架名。合成测试以不可运行的头字段和字节串覆盖以上规则及安装侧 [CoreServicesCompat](#五个恢复兼容库) 错配。尚无新库和真实完整目录。`macos-26` 上须复核 SDK 及实际链接结果，20C65 上另核系统符号和真机加载。

## PVG 着色器

[证据表第 46 行](phase4-release.tsv#L46)与[输入清单第 46 行](phase4-payload.tsv#L46)对应同一个普通文件。保留 1.2.4 发布件的原始字节，计入现有 73 项输入一次。工程不编入 `pvg_display.metal`，也不另行复制着色器库。

| 核对项 | 固定值 |
| --- | --- |
| deb 成员，角色 `vm` | `var/root/VirtualMac/payload/Frameworks/ParavirtualizedGraphics.framework/Versions/A/Resources/default.metallib` |
| 相对 VirtualMac.app，规则 `deb-file` | `payload/Frameworks/ParavirtualizedGraphics.framework/Versions/A/Resources/default.metallib` |
| 发布记录 | 19,635 字节，SHA-256 为 `85c7fa62f78d165b93b01dba3b6a1b23e496ac0a474e9fed6cf13ebe96481dd9`。无 UUID，无符号链接目标 |
| 框架内查找 | `Resources → Versions/Current/Resources`，`Versions/Current → A`。经链接查找的 `Resources/default.metallib` 必须解析到上面的实体 |

只取无后缀库。排除 macOS 备份、14 和 15 旧库、假设的 `default.ipados16.metallib`、AIR 中间文件，以及应用根或 VMM 资源目录的额外副本。位置正确但用其他库改名顶替时仍须通过原件哈希校验。

```powershell
python -B -X utf8 VirtualMac/scripts/validate-payload.py
python -B -X utf8 VirtualMac/scripts/test-payload.py PVGTests -v
```

- 默认入口与独立版总检查共用[校验器](../VirtualMac/scripts/validate-payload.py)。按[依赖报告](phase4-dependencies.md#pvg-着色器离线校验)核五个入口和资源槽、源码 LF 哈希、旧脚本逻辑行、版本选库与包内查找、发布记录、链接和工程阶段。源码哈希覆盖注释与排版，变更时要复核来源。脚本按当前引号和参数顺序匹配，不执行 Shell 或读取环境覆盖值。
- 以后提供完整目录时，`--inputs` 先验路径和类型，再核 `MTLB` 前缀、长度及完整 SHA-256。合成样本覆盖逐项缺失、错工具参数、备份回写、变体混用、错误绑定、错误选库、重复来源及同长同前缀的内容替换。当前只复核已有记录，没有重新读取发布库，也未对库做反射或运行测试。

## MetalCompat 与 Metal

[清单第 100 行](phase4-payload.tsv#L100) 要求主应用直接依赖 MetalCompat，且只从工程产品复制一份到 `payload/Frameworks/MetalCompat.dylib`。[第 33 行](phase4-payload.tsv#L33) 继续排除[同路径的发布旧库](phase4-release.tsv#L33)。系统 Metal 框架和 SDK 桩均不入包。输入总数仍为 73。

默认校验和独立版总检查按[依赖报告](phase4-dependencies.md#metal-框架重导出离线校验)核对两份 Objective-C 源码及其共享头、两项本地定义、默认设备调用和 BC 接口。沿实际工程引用检查源码归属、两套配置、主应用依赖及复制阶段。MetalCompat 的框架阶段只允许普通链接 Foundation，`OTHER_LDFLAGS` 必须恰为 `-Wl,-reexport_framework,Metal` 一项。另核三个普通链接 Metal 的目标。源码检查按仓内写法做文本匹配，不展开完整预处理条件。

```powershell
python -B -X utf8 VirtualMac/scripts/validate-payload.py
python -B -X utf8 VirtualMac/scripts/test-payload.py MetalTests -v
python -B -X utf8 VirtualMac/scripts/validate-standalone.py
```

两个默认入口共用[旧脚本检查](../VirtualMac/scripts/validate-payload.py#L1344)。按[改写、保存和两处审计的依据](phase4-dependencies.md#vmm-到-metalcompat-的旧脚本相对路径)核对 Metal 的原路径与相对名是否在同一对 `-change` 参数中，目标须为无后缀 VMM。先保存 16 版，再分出 15 版。旧包检查还须比较无后缀文件和 16 版，拒绝 XPC 私有目录。构建和旧包审计各自在正确的 VMM 上检查一次该相对名，缺项必须走失败分支。检查按现有脚本的逻辑行、引号和参数顺序匹配，不运行 Shell 或展开环境变量。

[合成测试](../VirtualMac/scripts/test-payload.py#L757)覆盖缺项、重复、错来源、层级和大小写、与 LaunchServicesCompat 互换、错目标、过早保存、保存后覆盖、比较错误变体和审计失效。整段注释、同名字符串、`@rpath` 安装名均不能替代正确的改写与审计。

`--inputs` [另核 VMM 实物引用](../VirtualMac/scripts/validate-payload.py#L2345)和下表的两项库命令。VMM 只取[第 90 行](phase4-payload.tsv#L90)原始 `.ipados16` 成员，使用无后缀落点，保留哈希、UUID 和最低版本 14.5 校验。第 89 行无后缀来源仍为 `exclude-alias`。新库须为 iOS 16.2 的 arm64e 动态库，保留 `VZ_METAL_BC_SUPPORT` 字符串检查并拒绝旧哈希和 UUID。

| 位置 | 签名前验收条件 |
| --- | --- |
| `VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine` 的包内依赖 | `@loader_path/../../../Frameworks/MetalCompat.dylib` 恰好一次，解析至清单中的工程产品。这里只核相对引用，实际加载类型待取证 |
| MetalCompat 的 `LC_ID_DYLIB` | `@rpath/MetalCompat.dylib` |
| MetalCompat 的 `LC_REEXPORT_DYLIB` | 预期仅一条 `/System/Library/Frameworks/Metal.framework/Metal`。普通或弱加载不能代替，拒绝旧 macOS 的 `Versions/A` 路径、错库、重复及损坏命令 |

**系统路径是签名前校验预期。** 仓内链接参数只给出框架名，尚无真实新库或完整目录。需用 `macos-26` 的实际 SDK 桩和产物复核这一预期，再独立验证 20C65 系统导出和真机加载。合成测试仅操作内存中的工程对象、源码文本、加载命令和字节串。

## InstallationCompat 与 DiskArbitration

[清单第 101 行](phase4-payload.tsv#L101) 只接受工程产品 `payload/Installation.xpc/Contents/Frameworks/InstallationCompat.dylib` 一份。发布版原件和无后缀别名继续排除。DiskArbitration 预期由系统提供，仓内桩不进入应用。输入仍为 73 项，MobileDevice 对下节五库的相对引用规则不变。

默认入口和独立版总检查共用[桩与工程校验](../VirtualMac/scripts/validate-payload.py)。按[依赖报告中的字段和符号](phase4-dependencies.md#diskarbitration-重导出离线校验)，逐项核对本地 TAPI v4 文件、唯一工程引用、目标与源码、Debug 和 Release 的链接参数、安装名及唯一复制。四份桩沿用仓内单文档、单导出组的格式和符号顺序。校验器只识别这种写法，未调用 Apple 工具。

```powershell
python -B -X utf8 VirtualMac/scripts/validate-payload.py
python -B -X utf8 VirtualMac/scripts/test-payload.py DiskArbitrationTests -v
```

有真实目录后，`--inputs` 要求本库为 iOS 16.2 的 arm64e 动态库，`LC_ID_DYLIB` 为 `@rpath/InstallationCompat.dylib`，且重导出列表恰好有一条指向 `/System/Library/PrivateFrameworks/DiskArbitration.framework/DiskArbitration` 的 `LC_REEXPORT_DYLIB`。保留原有 UUID、旧哈希、运行时标记和协议 3 检查。合成测试覆盖两处架构、逐个缺失或重复的符号、错桩、错目标、重复引用、误入构建阶段、漏传参数、加载命令缺失、重复、损坏以及普通或弱加载替代重导出。当前没有真实新库，`macos-26` 的链接结果和 20C65 系统导出仍待验证。

## 五个恢复兼容库

[工程生成器](../VirtualMac/scripts/generate-xcode-project.py) 已补齐[依赖核验第 3 节](phase4-dependencies.md#3-运行时目标与核对结果)记录的五个缺失目标。源码和桩均相对 `VirtualMac/vz/host/`。每个目标只编入表中一份 C 源码，作为主应用的直接依赖，Debug 和 Release 均为 iOS 16.2 的 arm64e 动态库。只允许主应用将对应的工程产品复制一次到 `payload/Installation.xpc/Contents/Frameworks/`，与原有的 `InstallationCompat.dylib` 同级。五库随宿主进程运行，不单独配置权限，工程仍禁用签名。

| 工程目标 | 源码 | 重导出桩 | 展开后的安装名 |
| --- | --- | --- | --- |
| CoreServicesCompat | `coreservices_compat.c` | 无 | `@rpath/CoreServicesCompat.dylib` |
| CoreUtilsCompat | `coreutils_compat.c` | `CoreUtils-iOS.tbd` | `@rpath/CoreUtilsCompat.dylib` |
| CrashReporterCompat | `crashreporter_compat.c` | 无 | `@rpath/CrashReporterCompat.dylib` |
| DiskImagesCompat | `diskimages_compat.c` | `DiskImages-iOS.tbd` | `@rpath/DiskImagesCompat.dylib` |
| SecurityCompat | `security_compat.c` | `Security-iOS.tbd` | `@rpath/SecurityCompat.dylib` |

校验器核对三份桩的工程引用、`-reexport_library` 参数、TAPI 版本、架构、系统安装名和导出符号。CoreUtils 和 DiskImages 指向系统 PrivateFrameworks，Security 指向系统 Frameworks。三份桩仅声明 `arm64-ios`，未改写架构，能否用于 arm64e 链接仍须验证。已有的 DiskArbitration 桩仍由 InstallationCompat 使用。

有真实输入后，`--inputs` 还要求 MobileDevice 对五个 `@loader_path/../../../<目标名>.dylib` 各有一条引用。逐库校验 `LC_ID_DYLIB`，三库各须有一条对应系统安装名的 `LC_REEXPORT_DYLIB`，另两库不得有重导出。旧库的 SHA-256 和 UUID 沿用原证据表排除。

## 二进制核验边界

- 对原样使用的附件文件验证长度和 SHA-256。VMM plist 按[平台元数据约定](#vmm-平台元数据)区分原件和签名前文件。按[原核验脚本](../VirtualMac/scripts/audit-release-inputs.py)核带 UUID 的 arm64e 薄片、iOS 平台 2、已实测的最低版本 14.5、链式修正及包内 `@loader_path` 目标。目标 16.2 与附件声明的最低版本分别记录。
- 只允许客户端将原件中唯一的 `/var/run/usbmuxd` C 字符串等长改为 `./mux.sock` 并补零。复用[现有检查](../VirtualMac/vz/patches/patch_mobiledevice_mux.py)，在内存还原这一个位置后比对附件哈希。残留系统路径、重复标记、错误填充或其他改动均失败。Installation.xpc 依赖私有工作目录，`mux.sock` 专供 USBMux，`usb.sock` 只负责虚拟 USB。静态核对 LaunchServicesCompat、InstallationCompat、install-usbmuxd 共用协议 3 的源文件和头。
- 对本地 iOS 产品检查 Mach-O 类型、架构、iOS 16.2 最低版本、UUID、库安装名及当前目标的关键字符串，排除已知旧文件的哈希、UUID 和旧部署路径。这些特征无法证明构建来源或协议的实际行为。后续应从受控构建取得各产品并记录哈希。原件和别名字节相同时，只有来源记录能区分二者。
- 检查通过只覆盖指定阶段。仍需核对真实 VMM 元数据和完整输入，验证 SDK、arm64e 链接与动态加载、系统符号、最终权限和签名后路由，并在真机验证恢复、断开和退出。
