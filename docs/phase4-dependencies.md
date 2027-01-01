# 第四阶段 · iPadOS 16.2 独立版依赖核验

核验日为 2026-12-31 UTC。对象为 M1 iPad Pro 2 TB、16 GB。工程基线 `d31ec76f367ac1132b299745d10b299cbda874f8`，参考源码 [VirtualMacOniPad e1b0e9a](https://github.com/nfzerox/VirtualMacOniPad/tree/e1b0e9a0baef8c9445dfda9b43e2ed6863f6d871) 和 [Henge 86c81d0](https://github.com/Leviidev/Henge/tree/86c81d05745541f23ee6d1bc8c253d2c689aa5ba)。本轮没有编译、签名、打包、安装附件或运行工作流。

**已定位主框架和两项 XPC 的真实候选文件，独立版输入仍未齐备。** 上游 `1.2.4` 有 16 系列变体，实测 Mach-O 最低版本为 14.5，且带有旧宿主库和系统 USBMux 路由。仓库中只有源码和核验记录，未保留外部二进制。下表区分尚缺的文件、未接入的源码和未验证的运行条件。

| 范围 | 已确认 | 仍缺少或必须验证 |
| --- | --- | --- |
| 启动、恢复 | 发布包有 Ventura 框架、固件、XPC 和恢复库 | 独立版的最终输入目录、来源选择、正确的平台元数据、协议 3 兼容库及改路由后的客户端。8 目标工程没有复制整套外部载荷 |
| 从 Apple 原始输入重建 | 22D68 来源、工具版本和部分 UUID 已锁定，DeviceSupport 原件实测匹配 | 本地无 22D68 IPSW、DSC 分片、文件系统原件和提取工具环境。未验证从头提取、重定位、图形着色器及两个 XPC 转换结果 |
| 16.2 系统兼容 | 找到 20C65 固件，核到公开索引及响应长度 | 缺目标机的 16.2 DSC 及导出符号审计，未确认实际 SDK 的 IOKit 头和链接桩、arm64e 加载及系统权限 |
| 用户功能 | 图标原图、GuestTools 与网络辅助源码在树内 | 缺工程接入的图标和新版客户机归档。共享网络无独立版服务管理方案。原生触控的 PVG 哈希不匹配 |

## 1. 可复核的发布来源

| 上游 | 版本和定位 | 实测范围 |
| --- | --- | --- |
| [VirtualMacOniPad Releases](https://api.github.com/repos/nfzerox/VirtualMacOniPad/releases?per_page=100) | 查询返回 9 个版本，最新正式版 [1.2.4](https://github.com/nfzerox/VirtualMacOniPad/releases/tag/1.2.4)，2026-11-08 UTC，release `437994442`，[标签提交](https://github.com/nfzerox/VirtualMacOniPad/commit/ee635ab2c81e7f667187ff5e173658d008fdd1a5) | 唯一上传附件 [VirtualMac_1.2.4.deb](https://github.com/nfzerox/VirtualMacOniPad/releases/download/1.2.4/VirtualMac_1.2.4.deb)，asset `722694269`，20,983,912 字节。没有独立 framework 包或独立版 tipa |
| [DeviceSupportMirror 1.0](https://api.github.com/repos/nfzerox/DeviceSupportMirror/releases/tags/1.0) | [DeviceSupport_macOS_27_beta.dmg](https://github.com/nfzerox/DeviceSupportMirror/releases/download/1.0/DeviceSupport_macOS_27_beta.dmg)，asset `499905798`，15,548,590 字节 | [setup.sh](../VirtualMac/setup.sh) 指定的第三方镜像。按资产名和哈希选择，排除同标签的 VirtualIntelMac ZIP。已核到原始 MobileDevice |
| [Henge Releases](https://api.github.com/repos/Leviidev/Henge/releases?per_page=100) | [0.3](https://github.com/Leviidev/Henge/releases/tag/0.3)，2026-11-10 UTC，`Henge.ipa`、`Henge.tipa` | 只查发布元数据。Henge 使用自己的模拟器，独立版沿用 [固定源码清单](../VirtualMac/vendor/restore/sources.json) 的 USBMux 等 58 个文件，不取 Henge 应用 |

两份附件的 GitHub `digest` 和本地文件 SHA-256 一致。`control.tar.xz` 的 `control` 给出 `com.mac.virtual`、`2:1.2.4+617.1f873e57cc`、`Architecture: all`。构建后缀 `1f873e57cc` 在参考仓和 GitHub 提交查询中均未解析成功，不能由标签推断构建提交。实际架构按每个 Mach-O 读取。

```text
d8765adda6257fa7712aeae126c7992c952f151519375b0224520ecfea50a078  VirtualMac_1.2.4.deb
d02e14429a02a78d8bf9d84df8ae55f5a03f2a00dbf58767f451b68eda417ca1  DeviceSupport_macOS_27_beta.dmg
```

### 复跑办法

在 `repo` 下，用 Python 3.12 和本机 7-Zip 操作上述指定版本的本地副本。命令中的文件名可替换为绝对路径。脚本只读，不联网，不运行包内程序，不落盘展开。仅核 deb 时省略 `--dmg` 和 `--seven-zip`。

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\VirtualMac_1.2.4.deb, .\DeviceSupport_macOS_27_beta.dmg
python -B -X utf8 VirtualMac/scripts/audit-release-inputs.py --deb .\VirtualMac_1.2.4.deb --dmg .\DeviceSupport_macOS_27_beta.dmg --seven-zip 'C:\Program Files\7-Zip\7z.exe'
```

[逐文件证据表](phase4-release.tsv) 覆盖 `data.tar.xz` 中选定的 91 条记录，包括 18 个符号链接、38 个带 UUID 的 Mach-O。`deb_path` 去掉开头 `./`，`app_path` 相对 `Payload/VirtualMac.app/`，`-` 表示无独立版目标或不适用。哈希针对原始发布附件里的成员，处理或重新签名后应另记哈希。链接按 `symlink` 字面值核对。

- `vm`、`restore`、`graphics`、`icon` 为按功能整理的候选，`reroute` 需要改路由，`rebuild` 必须使用当前源码的对应产物。
- `alias` 为核对用的无后缀原件，`legacy` 为旧系统副本，`network` 没有已定义的独立版去向，`exclude` 为明确排除的旧部署文件。证据表不能直接当复制清单。
- [复核脚本](../VirtualMac/scripts/audit-release-inputs.py) 验整包、大小、成员 SHA-256、UUID、架构、平台、minOS、链式修正命令和链接。此次 53 个普通文件与 15 个链接有候选目标，20 条 `@loader_path` 命令都能映射，含将被替换的旧库。该结果不证明替换后的导出符号、系统依赖或运行时软加载成功。

## 2. 原始固件与提取工具

下文 `B` 为 `VirtualMac/build` 或 `VZ_BUILD_ROOT`。两个 Apple 链接均实查 HEAD 200，长度与索引一致。未下载 IPSW，表中哈希是待比对值。以后对完整文件运行 `Get-FileHash -Algorithm SHA256`，核对字节数、`BuildManifest.plist` 的版本、构建号与机型，再核分片和提取结果。

| 用途 | 原始来源和预期位置 | 字节数与 SHA-256 |
| --- | --- | --- |
| 提取载荷 | [UniversalMac_13.2.1_22D68_Restore.ipsw](https://updates.cdn-apple.com/2023WinterFCS/fullrestores/032-48346/EFF99C1E-C408-4E7A-A448-12E1468AF06C/UniversalMac_13.2.1_22D68_Restore.ipsw)，[索引](https://api.ipsw.me/v4/ipsw/MacBookAir10,1/22D68) 与 `setup.sh` 一致。输入 `VZ_MACOS_IPSW`，展开到 `B/inputs/macos/22D68__MacOS/` | 12,494,476,408 · `0310220c8a540dc53a92ec9f9e0894db627d8f97fd18c3275eb96865a6e5fe04` |
| 目标 ABI 审计 | [iPad_Pro_Spring_2021_16.2_20C65_Restore.ipsw](https://updates.cdn-apple.com/2022FallFCS/fullrestores/032-13978/45A98883-7F06-4050-990B-69A2CA2F4C88/iPad_Pro_Spring_2021_16.2_20C65_Restore.ipsw)，[IPSW.me](https://api.ipsw.me/v4/ipsw/iPad13,4/20C65) 与 [AppleDB](https://github.com/littlebyteorg/appledb/blob/main/osFiles/iPadOS/20x%20-%2016.x/20C65.json) 交叉核对，覆盖 iPad13,4 至 iPad13,11。可放 `B/compat/ipados-16.2/`，显式指定实际 DSC 文件 | 6,086,215,702 · `fc88a16aca881b953f849ee347cb6c5535e858a9df6596aba1b0cbbe2cef9113` |

`prepare-inputs.sh` 的 iPad 审计路径是 iPad14,3–6 的 16.3.1 `20D67`，`fetch-ipados-compat-cache.sh` 没有 16.2 分支。`setup.sh` 完整旧流程还取 Big Sur 11.6 `20G165`、iPadOS 14.5 `18E199`，全量审计加上 15.0 `19A346` 和 16.3.1。这些是旧版分支或审计输入，不应列为 16.2 独立运行时必需件。用户另选的 macOS 客户机恢复镜像在运行时使用，不随应用分发。

### uncache.py 的版本与边界

[上游文件](https://github.com/nfzerox/VirtualMacOniPad/blob/e1b0e9a0baef8c9445dfda9b43e2ed6863f6d871/VirtualMac/vz/uncache.py) 已在 repo。以下均相对 `VirtualMac/`，以本地文件 CRLF 转 LF 后的字节和参考仓 `git show <提交>:VirtualMac/<路径>` 原始内容逐一比较，`1.2.4` 标签与 `e1b0e9a` 两处都相同。

```text
0759ac77fb196506312a6b15d5b84ebc853ef0d2f791ee7ceee9f7ae76ca9071  vz/uncache.py
e19f43b9bd848e758496628d0ee815888750992e2251cbbf7ebe98ac4c02c71e  vz/stamp_ios.py
6e6e1ae296e777c063e89d8c1bbc64b8145f1b39d016674bb1c7af8ca277ccea  requirements.lock.txt
5376647c3cc7393a67bc436083cd698311c9de059e1334e1e67b9ce11d526ebc  patches/dyldextractor-2.2.2-arm64e.patch
95c83054051f8a34cc5c4ff358ba816bca4c75399a8fe917d46d7a798de30176  vz/ipsw_patches/dyld_a2sb.go
```

- [bootstrap.sh](../VirtualMac/scripts/bootstrap.sh) 和 [版本锁](../VirtualMac/requirements.lock.txt) 指定 `dyldextractor 2.2.2`、`capstone 4.0.2`、`progressbar2 4.5.0`、`python-utils 3.9.1`、`setuptools 80.10.2`、`typing_extensions 4.15.0`。PyPI 六项版本均存在。[DyldExtractor wheel](https://pypi.org/pypi/dyldextractor/2.2.2/json) 实测 SHA-256 `c054d0fff443df2a261686e0a8674766aa6009d1e827b6debd39181a76249cc6`。补丁 4 个原始块与 wheel 的 `DyldExtractor/converter/objc_fixer.py` 第 426、465、476、1051 行起的内容一致。将来要核 `B/toolchain/venv/bin/{python3,dyldex}` 和补丁标记 `relativeMethodSelectorBaseAddressOffset`、`_buildLocalProtocolMap`。没有安装依赖、应用补丁或验证 arm64 主机的 Capstone。
- [blacktop/ipsw 固定提交](https://github.com/blacktop/ipsw/blob/b7229017247457d7cf310c942dd9910e485624b3/go.mod) 存在，`go.mod` 声明 `go 1.26.0`。上游用 CGO 及自带 `dyld_a2sb.go`，目标 `B/toolchain/bin/ipsw-a2sb`。将来核 `VZ_IPSW` 指向它且 `dyld a2sb --help` 成功，普通 `ipsw` 未证明有该扩展。
- [build-frameworks.sh](../VirtualMac/scripts/build-frameworks.sh) 要 `dyld_shared_cache_arm64e`、`.01` 和实际所需的其余同版本分片。`dyldex` 先给原始映像，`uncache.py` 的五个参数为 DSC、映像名、原始映像、输出、`compact`，主机测试分支 `VZ_MAC=1` 与 iOS 输出分开。中间目录为 `B/frameworks/{raw,macos,ios,bundles/ios}`。还要原始 Resources、XPC、iOS 平台转换和逐库适配。`stamp_ios.py` 会调用签名程序，本轮未运行这些脚本。只验证已有 deb 时无需运行提取链。

## 3. 运行时目标与核对结果

以下路径相对 `VirtualMac.app/`。`P = payload/`，`F = payload/Frameworks/`，`I = payload/Installation.xpc/Contents/Frameworks/`。deb 里 `P` 的来源为 `var/root/VirtualMac/payload/`。框架有版本目录时，名称入口应指向 `Versions/Current/<名称>`，`Resources` 指向 `Versions/Current/Resources`，`Versions/Current` 指向 `A`。必须在最终目录复查链接和执行位，保留真实的 `Versions/A` 层级供相对加载路径使用。

### 主应用与虚拟机

[VirtualMacApp.m](../VirtualMac/vz/host/VirtualMacApp.m) 的 `loadExtractedFrameworks` 先载入根目录 `VZHostCompat.dylib`，再以 `RTLD_NOW | RTLD_GLOBAL` 顺序加载 vmnet、Hypervisor、ParavirtualizedGraphics、Virtualization。任一失败都会中断，关闭客机网络也不免除 vmnet 和 Netrb。以下映像的原始来源都是 22D68 的 arm64e DSC。表内为 deb 实测 UUID，前四项和 VideoToolbox 经 [框架脚本](../VirtualMac/scripts/build-frameworks.sh) 与 [视频脚本](../VirtualMac/scripts/build-ipad-videotoolbox.sh) 的已知值核对。

| 目标文件，均在 F 下 | UUID | 约束 |
| --- | --- | --- |
| `Hypervisor.framework/Versions/A/Hypervisor` | `1B1E116F-81FD-3FD6-B424-52D4FA96E9AB` | 必需，核与 Virtualization 的绝对安装名一致 |
| `ParavirtualizedGraphics.framework/Versions/A/ParavirtualizedGraphics` | `732073AB-34E5-38C9-A919-53B628977BDB` | 必需，以下简称 PVG |
| `Virtualization.framework/Versions/A/Virtualization` | `DCFC0A79-7728-3089-94D7-1508E71F38E5` | 必需，包版本 104.7.1 |
| `MetalSerializer.framework/Versions/A/MetalSerializer` | `9C249FB4-2C87-3099-807B-2A3B063C79FA` | PVG 弱加载，保留图形能力时核对 |
| `vmnet.framework/vmnet` | `CEF69A81-A3E7-3CB9-9675-DC775F878B7C` | [vmnet 脚本](../VirtualMac/scripts/build-ipad-vmnet.sh)，强加载相邻 Netrb |
| `Netrb.framework/Netrb` | `4BD24895-9A9C-3D56-978A-11A790AA5CB2` | [Netrb 脚本](../VirtualMac/scripts/build-ipad-netrb.sh)，需核网络服务可达性 |
| `VideoToolbox.framework/VideoToolbox` | `3CDCD75D-0D43-3B00-8F86-8F3DCED33F5D` | VMM 弱加载，视频加速待验证 |

- `F/Virtualization.framework/Versions/A/Resources/` 中 `AVPBooter.vmapple2.bin`、`VZG11.fd`、`VZG21.fd` 三个文件实测哈希均与 [prepare-inputs.sh](../VirtualMac/scripts/prepare-inputs.sh) 一致。`VZ_BOOTER_RELATIVE` 走框架根的 `Resources` 链接。`F/ParavirtualizedGraphics.framework/Versions/A/Resources/` 有 `AppleParavirtEFI.rom` 和 `default.metallib`，后者以 `MTLB` 开头。iOS 16 的着色器源码为 `vz/shaders/pvg_display.metal`，上游使用 Metal 3.0，`default.macos.metallib` 不能替代。
- deb 另含 DiskImages2 和 VideoToolboxParavirtualizationSupport，UUID 也匹配脚本。16 变体强加载系统 DiskImages2，视频库弱加载系统 VideoToolboxParavirtualizationSupport，不能把旧系统的包内副本当作 16.2 的系统兼容性证明。`LibCxx.dylib`、14/15 兼容目录和旧版适配库不作为 16.2 输入。

### Hypervisor 包内加载离线校验

2027-01-01 UTC 增补。**两个宿主按包内路径预加载 Hypervisor。单独派生的 VMM 通过自己的相对依赖加载它。Virtualization 仍保留系统绝对依赖。** 绝对名称与已加载映像的安装名相同是[签名前验收条件](phase4-payload.md#hypervisor-包内加载)，在 20C65 上能否绑定到预期映像仍待验证。

#### 发布记录和脚本对照

[1.2.4 附件记录](phase4-release.tsv#L26)和[选取清单](phase4-payload.tsv#L26)第 26 至 31 行列出同一组文件。下表相对 `payload/Frameworks/Hypervisor.framework/`，deb 来源在应用内路径前加 `var/root/VirtualMac/`。三个链接分别为 `Hypervisor → Versions/Current/Hypervisor`、`Resources → Versions/Current/Resources`、`Versions/Current → A`。保留 `Versions/A` 实体。

| 普通文件 | 字节 | 发布件 SHA-256 |
| --- | ---: | --- |
| `Versions/A/Hypervisor` | 182608 | `c40d039280f8048b9e921d2ea7181e50e7e6dd693614cc494baa4d7f43d8efe4` |
| `Versions/A/Resources/Info.plist` | 1409 | `940679a6ef3a412f7232ebf2cb7041b9a763cd874db71057256131a7ee51e831` |
| `Versions/A/Resources/version.plist` | 457 | `644669e45c0189d87b20548497c04ba568b2c547587c5d11977192ce157c0313` |

Hypervisor 的 UUID 为 `1B1E116F-81FD-3FD6-B424-52D4FA96E9AB`，与 [22D68 框架脚本](../VirtualMac/scripts/build-frameworks.sh#L32)一致。另核[第 58 行 Virtualization](phase4-release.tsv#L58)和[第 90 行 VMM 的 .ipados16 成员](phase4-release.tsv#L90)的来源、长度、SHA-256 和 UUID。此前核验已记录 Virtualization 强引用绝对路径。[附件核验器](../VirtualMac/scripts/audit-release-inputs.py#L39)只返回去掉前缀的相对依赖，TSV 也没有逐条加载命令。不能由此推定 VMM 的命令类型或 Hypervisor 的实际安装名。本轮没有重取附件或读取这三个真实 Mach-O。

- [build-frameworks.sh](../VirtualMac/scripts/build-frameworks.sh#L54) 的 iOS 分支指定 `VZ_WEAKEN="MetalSerializer,vmnet"`。[uncache.py](../VirtualMac/vz/uncache.py#L124) 在[非 VZ_MAC 分支](../VirtualMac/vz/uncache.py#L1333)对安装名和依赖名去掉框架的 `Versions/<版本>/`，再按列表弱化。Hypervisor 不在该列表中。脚本另将可执行文件和资源放到版本目录并创建上述链接。
- [VM 脚本](../VirtualMac/scripts/build-ipad-vm.sh#L169)复制共享框架，宿主 Virtualization 在此处仅改 vmnet 路径。[VMM 的 -change](../VirtualMac/scripts/build-ipad-vm.sh#L327)把 `/System/Library/Frameworks/Hypervisor.framework/Versions/A/Hypervisor` 改为 `@loader_path/../../../Frameworks/Hypervisor.framework/Hypervisor`，再[保存 16 版](../VirtualMac/scripts/build-ipad-vm.sh#L410)。[旧包检查](../VirtualMac/scripts/audit-ipad-package-stage.sh#L285)也列出此路径。`otool -L` 查到名称不能证明加载类型。
- [Virtualization 的另一条改写](../VirtualMac/scripts/build-ipad-vm.sh#L531)只针对 `Virtualization.ipados14.input`。其 `@loader_path/../../../Hypervisor.framework/Hypervisor`、Big Sur 实现与 14/15 兼容目录均不用于 16。以上框架脚本、uncache.py、DSC 脚本与固定提交 `e1b0e9a` 按 LF 比对一致，VM 脚本只比对相关段。未执行旧脚本。

#### 运行时路径与 DSC 特例

| 进程或映像 | 从仓内能确认的路径与顺序 |
| --- | --- |
| [VirtualMac](../VirtualMac/vz/host/VirtualMacApp.m#L4492) | 先加载应用根的 VZHostCompat，再从 `VZBundlePayloadPath()` 下依次加载 vmnet、Hypervisor、ParavirtualizedGraphics、Virtualization |
| [install-macos](../VirtualMac/vz/install/install_macos.m#L376) | 从 `VZ_RUNTIME_ROOT` 加载 `Install/VZHostCompat.dylib`，再从 `payload/Frameworks` 依次加载 Hypervisor、ParavirtualizedGraphics、Virtualization。这个数组没有 vmnet |
| 两个宿主共同要求 | 两处都用 `RTLD_NOW \| RTLD_GLOBAL`，经框架根入口加载，失败即返回，框架加载后才重绑定。独立版源码中未见两个宿主设置 `DYLD_FRAMEWORK_PATH` |
| 两种流程共用的 VMM | 从 `payload/VirtualMachine.xpc/Contents/MacOS/` 上溯三级到 `payload/`，经共享框架入口到同一个 `Versions/A/Hypervisor`。宿主预加载无法替代这个独立进程的依赖检查 |

[audit-ipados-dsc.py](../VirtualMac/scripts/audit-ipados-dsc.py#L265) 在传入的任一根下找到 `Frameworks/Hypervisor.framework/Versions/A/Hypervisor` 普通文件时，对完全等于 `/System/Library/Frameworks/Hypervisor.framework/Hypervisor` 的依赖跳过[系统安装名查找](../VirtualMac/scripts/audit-ipados-dsc.py#L293)，对归属该依赖的导入也跳过[系统导出查找和计数](../VirtualMac/scripts/audit-ipados-dsc.py#L317)。该条件用 `is_file()`，可跟随链接，不校验哈希、安装名、符号或实际加载者。缺文件或绝对名称不符时仍走普通系统检查。VMM 的相对引用走一般的包内分支。将来须显式指定 `--host-major 16` 并把应用目录及其 `payload` 分别作为根，只有应用目录时不会在下一级自动寻找此文件。脚本注释提到的环境变量和跳过结果都不能证明重定向生效。

1. **真实输入与 macos-26** 上重新核附件来源，用 `--inputs` 及 `otool -l` 复核三处加载命令、最终链接和文件权限，核两个 arm64 宿主与 arm64e 库的实际链接、导入、导出和绑定需求。单列弱导入和动态查找。
2. **20C65 与 M1 真机**上使用该构建的 DSC 分片核系统提供方，另核跳过的 Hypervisor 导入与包内导出。分别记录两个宿主以及 VMM 实际命中的映像路径、UUID 和符号提供方，特别是 Virtualization 的绝对依赖是否由预加载映像满足。对照[主应用](../VirtualMac/vz/host/VirtualMac-Standalone.entitlements)、[安装器](../VirtualMac/vz/install/install-macos.entitlements)和 [VMM](../VirtualMac/vz/patches/vmm.ents.xml)原有独立权限，核最终签名、系统授予、虚拟机创建、普通启动及恢复。20D67 审计不能替代上述结果。

### vmnet 与 Netrb 包内依赖离线校验

2027-01-01 UTC 增补。**主应用必须先加载 vmnet，安装器没有这一步。两者都加载 Virtualization，另一个进程 VMM 有自己的 vmnet 依赖。** 两个框架在同一份签名前目录中各保留一个普通文件。Virtualization 的弱加载约定不改变这两项的必选规则。

#### 发布证据和来源

按[固定 1.2.4 附件](#1-可复核的发布来源)的记录核对。下表路径相对 `payload/Frameworks/`，来源在应用内路径前加 `var/root/VirtualMac/`。发布角色均为 `vm`，无链接。两份提取脚本都没有固定 UUID，表中 UUID 来自发布记录。

| 文件 | 字节 | SHA-256 | UUID |
| --- | ---: | --- | --- |
| [vmnet.framework/vmnet](phase4-release.tsv#L61) | 118864 | `3c7582ab85f73bbe1aefd28dae32ad2523c4d842d0766cc3d86d27e97f8b78b6` | `CEF69A81-A3E7-3CB9-9675-DC775F878B7C` |
| [Netrb.framework/Netrb](phase4-release.tsv#L40) | 117904 | `403b8a6e55e89588ecc42099566387d30af7f25945d2ed89461255e2a2d8f364` | `4BD24895-9A9C-3D56-978A-11A790AA5CB2` |

[离线校验器](../VirtualMac/scripts/validate-payload.py#L818)还核[第 58 行 Virtualization](phase4-release.tsv#L58)和[第 90 行 VMM](phase4-release.tsv#L90)的来源、大小、摘要和 UUID。VMM 只取 `.ipados16` 成员，落点去掉后缀。两张 TSV 均未记录逐条加载命令。[原附件核验器](../VirtualMac/scripts/audit-release-inputs.py#L39)保留相对路径，未保留命令类型或安装名。本次没有重新取得附件或实测四个 Mach-O。

[vmnet](../VirtualMac/scripts/build-ipad-vmnet.sh#L8) 和 [Netrb](../VirtualMac/scripts/build-ipad-netrb.sh#L8) 分别从默认的 22D68 arm64e DSC 取 `<名称>.framework/Versions/A/<名称>`，经 `uncache.py` 的 `compact` 路径和 `stamp_ios.py` 输出到无版本层的框架。脚本可复用已有原始映像并允许环境覆盖。[Netrb 脚本](../VirtualMac/scripts/build-ipad-netrb.sh#L41)另有默认开启的查找调整开关。脚本声明无法确定附件的实际选项或服务可达性。提取脚本、框架脚本、转换器、字符串改写和旧包检查与 `e1b0e9a` 参考树按 LF 对照一致，VM 脚本仅比对相关段。本轮未执行这些脚本。

#### 宿主和三条相对引用

- [VirtualMac](../VirtualMac/vz/host/VirtualMacApp.m#L4492) 先加载根部 VZHostCompat，再从 [VZBundlePayloadPath()](../VirtualMac/vz/host/VZRuntimePaths.m#L28) 追加 `Frameworks/vmnet.framework/vmnet`，随后加载 Hypervisor、ParavirtualizedGraphics、Virtualization。[启动入口](../VirtualMac/vz/host/VirtualMacApp.m#L5237)在创建配置前完成加载。[关闭客机网络](../VirtualMac/vz/host/VirtualMacApp.m#L4702)只影响后续配置。
- [install-macos](../VirtualMac/vz/install/install_macos.m#L376) 从 `VZ_RUNTIME_ROOT` 加载 `Install/VZHostCompat.dylib`，再按 `payload/Frameworks/` 下的路径加载后三个框架。数组中没有 vmnet。两个宿主都用 `RTLD_NOW | RTLD_GLOBAL`，加载失败即中止，都未显式预加载 Netrb。安装器仍可能通过 Virtualization 间接载入 vmnet。

[签名前约定](phase4-payload.md#vmnet-与-netrb-包内依赖)按每个加载者自己的文件目录解析 `@loader_path`。[VM 脚本](../VirtualMac/scripts/build-ipad-vm.sh#L169)的 `VMM_FRAMEWORKS` 和 `FRAMEWORKS` 都指向 `payload/Frameworks`。两处字符串改写使用[同一脚本](../VirtualMac/vz/patches/patch_macho_cstring.py#L7)，只替换匹配的字符串并补零。

| 加载者与目标 | 相对路径的解析 | 加载类型的依据 |
| --- | --- | --- |
| [VMM → vmnet](../VirtualMac/scripts/build-ipad-vm.sh#L339) | 从 `VirtualMachine.xpc/Contents/MacOS/` 上溯三级到 `payload/`，再进入 `Frameworks/vmnet.framework/vmnet` | 预期普通强加载。`install_name_tool -change` 改掉带 `Versions/A` 的系统名，[随后保存 16 版](../VirtualMac/scripts/build-ipad-vm.sh#L410)。这条改写和 `otool -L` 的路径检查不能证明原命令类型，需实物复核 |
| [Virtualization → vmnet](../VirtualMac/scripts/build-ipad-vm.sh#L174) | 从 `Virtualization.framework/Versions/A/` 上溯三级已到共享框架目录，直接进入 `vmnet.framework/vmnet` | 预期弱加载。[框架脚本](../VirtualMac/scripts/build-frameworks.sh#L54)的 iOS 分支传 `VZ_WEAKEN="MetalSerializer,vmnet"`。[转换器](../VirtualMac/vz/uncache.py#L1333)在非 `VZ_MAC` 分支先去掉版本层，再把匹配的普通加载[改为弱加载](../VirtualMac/vz/uncache.py#L143)。VM 脚本另改路径 |
| [vmnet → Netrb](../VirtualMac/scripts/build-ipad-vm.sh#L202) | 从 `vmnet.framework/` 上溯一级，进入相邻 `Netrb.framework/Netrb` | 先前发布核验记录为强加载。vmnet 的独立提取命令未显式弱化 Netrb。VM 脚本把原 `PrivateFrameworks` 绝对名改为相对名，[旧检查](../VirtualMac/scripts/build-ipad-vm.sh#L632)只查名称 |

14 版的[专用 VMM 改写](../VirtualMac/scripts/build-ipad-vm.sh#L442)、兼容目录及网络适配代码不进入这条 16 版依赖链。[另六项网络共享成员](phase4-payload.tsv#L11)仍排除。保留主应用和 VMM 的 `com.apple.vm.networking` 声明，安装器未增加该键。没有新增服务、目标或权限。

#### 实物与 20C65 待验项

1. 取得真实输入后先核整包和所选成员，再用 `--inputs` 和 `otool -l` 复核两项安装名和三条加载命令，逐条比对导入与包内导出。区分框架弱加载与单个符号的弱导入。旧 [DSC 检查](../VirtualMac/scripts/audit-ipados-dsc.py#L287)跳过相对依赖和仅由包内映像提供的导入，不能证明包内符号齐备。
2. 用 M1 目标的 20C65 DSC 分片复核系统依赖和导出。在真机分别记录主应用、安装器和 VMM 命中的映像路径、UUID、符号提供方及系统授予，验证普通启动、恢复、网络关闭时的启动和服务可达性。20D67 的结果不能替代 20C65 验证。NAT、桥接、DHCP、DNS 和 IPv6 仍待独立验证。

### PVG 对 MetalSerializer 包内弱加载离线校验

2027-01-01 UTC 增补。**PVG 预期以一条弱加载命令引用包内 MetalSerializer。签名前清单仍要求完整的 MetalSerializer 框架。** 弱加载描述的是 Mach-O 依赖类型，不能据此删掉框架或推断符号都可缺失。

#### 发布记录和框架入口

对照 [1.2.4 发布证据](phase4-release.tsv#L34)与[选取清单](phase4-payload.tsv#L34)。以下路径相对 `payload/Frameworks/`，deb 成员名在应用内路径前加 `var/root/VirtualMac/`。第 34 至 39 行角色为 `graphics`，三个文件和三个链接。第 41 至 48 行角色为 `vm`，五个文件和三个链接。两个二进制的 UUID 也与 [22D68 提取声明](../VirtualMac/scripts/build-frameworks.sh#L32)一致。

| 发布成员 | 字节 | SHA-256 | UUID |
| --- | ---: | --- | --- |
| [MetalSerializer.framework/Versions/A/MetalSerializer](phase4-release.tsv#L36) | 465824 | `953ba4c2dbab13b2f041442772c67bd01cee722eed553d5798364d2d1678a59d` | `9C249FB4-2C87-3099-807B-2A3B063C79FA` |
| [MetalSerializer.framework/Versions/A/Resources/Info.plist](phase4-release.tsv#L37) | 1476 | `a0fdc113e5aeecc56fff3023cb48880b627e4ae1056c7bc5a9ac8324d3b13345` | 无 |
| [MetalSerializer.framework/Versions/A/Resources/version.plist](phase4-release.tsv#L38) | 450 | `736ee34256f93f2f2cb321341809f5fa4396dbbbee72df77b665e7386af09989` | 无 |
| [ParavirtualizedGraphics.framework/Versions/A/ParavirtualizedGraphics](phase4-release.tsv#L43) | 535216 | `58e26194ec924f3d66ca9110c7c31b35799258cefbdcb31b2b66595759652588` | `732073AB-34E5-38C9-A919-53B628977BDB` |

[资源准备脚本](../VirtualMac/scripts/prepare-inputs.sh#L40)分别从 22D68 的 `System/Library/Frameworks` 和 `System/Library/PrivateFrameworks` 取 PVG 与 MetalSerializer 的资源。[MetalSerializer 的 Info.plist 预期哈希](../VirtualMac/scripts/prepare-inputs.sh#L160)与上表相同。两框架各自保留 `<名称> → Versions/Current/<名称>`、`Resources → Versions/Current/Resources` 和 `Versions/Current → A`。逐一解析二进制和资源路径，包括 PVG 两份 plist、`AppleParavirtEFI.rom` 与 [default.metallib](#pvg-着色器离线校验)。原生触控另验 PVG 整文件哈希，已有差异仍保留。

#### 弱加载和路径的不同依据

1. [框架脚本](../VirtualMac/scripts/build-frameworks.sh#L54)在含 PVG 的共享映像循环中向 iOS 转换传入 `VZ_WEAKEN="MetalSerializer,vmnet"`。供主机测试的命令另设 `VZ_MAC=1`。[MetalSerializer 自身](../VirtualMac/scripts/build-frameworks.sh#L107)单独提取，输出到 `frameworks/bundles/ios/MetalSerializer.framework`。它的提取命令不能说明 PVG 如何加载它。
2. [uncache.py 的非 VZ_MAC 分支](../VirtualMac/vz/uncache.py#L1333)先[去掉安装名与依赖名中的版本层](../VirtualMac/vz/uncache.py#L124)，再[按路径子串匹配](../VirtualMac/vz/uncache.py#L143)把普通 `LC_LOAD_DYLIB`（`0xC`）改为 `LC_LOAD_WEAK_DYLIB`（`0x80000018`）。`0x8000001F` 表示重导出。原命令类型、实际环境和匹配次数仍需实物复核。转换器注释中的零绑定目标没有在本轮独立验证。
3. [VM 脚本](../VirtualMac/scripts/build-ipad-vm.sh#L209)将框架放到共享目录，`VMM_FRAMEWORKS` 与 `FRAMEWORKS` 均指向 `payload/Frameworks`。在 **PVG 实体** 上把 `/System/Library/PrivateFrameworks/MetalSerializer.framework/MetalSerializer` 改为 `@loader_path/../../../MetalSerializer.framework/MetalSerializer`。[字符串工具](../VirtualMac/vz/patches/patch_macho_cstring.py#L7)默认要求整个文件中原 C 字符串恰好一次，替换后补零。它不解析命令类型。从 `ParavirtualizedGraphics.framework/Versions/A/` 上溯三级已到共享框架目录，再经 MetalSerializer 名称链接到实体。
4. [主应用](../VirtualMac/vz/host/VirtualMacApp.m#L4512)和[安装器](../VirtualMac/vz/install/install_macos.m#L382)按框架根入口加载 PVG，未显式预加载 MetalSerializer。[VMM 到 PVG](../VirtualMac/scripts/build-ipad-vm.sh#L330)从 XPC 的 `Contents/MacOS/` 上溯三级到 `payload/`，其相对名才包含 `../../../Frameworks/`。[旧包检查](../VirtualMac/scripts/audit-ipad-package-stage.sh#L31)核文件存在，[旧版变体](../VirtualMac/scripts/build-ipad-vm.sh#L485)另行复制。以上路径、[调试时按类查找](../VirtualMac/vz/host/pvg_trace.m#L503)及 [MetalCompat 的 Metal 重导出](#metal-框架重导出离线校验)都不能代替 PVG 的弱加载命令。

本轮按 LF 对照固定参考提交 `e1b0e9a`，资源准备、框架、旧包检查、uncache、stamp_ios 和字符串改写脚本一致，VM 脚本仅对照相关段。未执行旧脚本或重取附件。两张 TSV 不含加载命令，[原附件核验器](../VirtualMac/scripts/audit-release-inputs.py#L39)仅返回去前缀的相对依赖。此前报告记录为弱加载，[两个安装名和命令类型](phase4-payload.md#pvg-与-metalserializer)仍作为签名前验收条件。

#### 实物和 20C65 待验

- 取得真实附件后先核整包与成员，在完整签名前目录用 `--inputs` 和 `otool -l` 复核两项安装名、弱加载命令、链接和权限，逐项核 PVG 的实际导入、弱导入、绑定目标及 MetalSerializer 导出。仅凭 `otool -L` 的路径无法确认类型。
- [旧 DSC 审计](../VirtualMac/scripts/audit-ipados-dsc.py#L287)跳过相对依赖和仅有包内候选的导入。须用 M1 对应的 20C65 DSC 分片核实际系统依赖、导出和同名映像，再在真机分别记录两个宿主及 VMM 命中的路径、UUID、符号提供方和类可用性，验证普通启动、恢复与图形显示。20D67 的审计和合成数据均不能替代这些验证。

### VMM 对 VideoToolbox 包内弱加载离线校验

2027-01-01 UTC 增补。**iPadOS 16 的 VMM 从包内加载 VideoToolbox，后者按系统绝对路径查找私有支持框架。** [签名前规则](phase4-payload.md#vmm-与-videotoolbox)分别要求两条弱加载。第 49 行的包内文件仍是必选项。第 50 行只记录旧系统用的 Ventura 副本。

#### 第 49、50 行与 VMM 来源

以下路径相对 `payload/Frameworks/`，deb 来源前缀为 `var/root/VirtualMac/payload/Frameworks/`。两者均为无版本层的普通文件。两个 UUID 与 [22D68 视频脚本](../VirtualMac/scripts/build-ipad-videotoolbox.sh#L8)相符。

| [发布记录](phase4-release.tsv#L49) | 字节 | SHA-256 | UUID | [独立版决定](phase4-payload.tsv#L49) |
| --- | ---: | --- | --- | --- |
| 49 · `VideoToolbox.framework/VideoToolbox` | 4978016 | `679ad19c6f1b682549e75a001a5f62fdee9abfa90d6bfc045fa4c38865a503e7` | `3CDCD75D-0D43-3B00-8F86-8F3DCED33F5D` | `graphics` → `deb-file`，保留原件一份 |
| 50 · `VideoToolboxParavirtualizationSupport.framework/VideoToolboxParavirtualizationSupport` | 100384 | `31dc6c6328e25de508cb451f71822d1e23bddab79b99142925a8615f575f4f54` | `E13E3D99-0D6A-3C9B-A1FB-2B76E247A7B6` | `legacy` → `exclude-legacy`，无应用落点。不得将这个 UUID 用作 20C65 系统映像的预期值 |

[第 90 行](phase4-release.tsv#L90)取 `var/root/VirtualMac/payload/VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine.ipados16`，1,939,680 字节，SHA-256 `2f8f813777559ee15f2903b3cb4f55118fbbd26ce5a5f07141181776ce179d4a`，UUID `BAC451C3-70AB-3259-B77E-91F5673D15E1`。按 `deb-xpc16` 去掉来源前缀和版本后缀。[第 89 行](phase4-payload.tsv#L89)的同字节别名仍排除。旧脚本从 [22D68 的 Virtualization XPC](../VirtualMac/scripts/build-ipad-vm.sh#L26)取 [arm64e 薄片](../VirtualMac/scripts/build-ipad-vm.sh#L191)，与两个视频框架的 DSC 来源分开。

#### 两条加载命令的依据

1. **VMM → 包内 VideoToolbox**。[路径改写](../VirtualMac/scripts/build-ipad-vm.sh#L350)把 `/System/Library/Frameworks/VideoToolbox.framework/Versions/A/VideoToolbox` 改为 `@loader_path/../../../Frameworks/VideoToolbox.framework/VideoToolbox`，再[保存 16 版](../VirtualMac/scripts/build-ipad-vm.sh#L410)。从 `VirtualMachine.xpc/Contents/MacOS/` 上溯三级到 `payload/`，再进入共享框架目录。`install_name_tool -change` 只给出新旧名称。**类型依据**是[旧包检查](../VirtualMac/scripts/audit-ipad-package-stage.sh#L197)按该路径从 `otool -l` 取命令，要求 15、16 为 `LC_LOAD_WEAK_DYLIB`，14 为 `LC_LOAD_DYLIB`。[14 版补丁](../VirtualMac/vz/patches/patch_ipados14_vmm_videotoolbox_import.py#L18)要求匹配唯一弱命令，只把命令字从 `0x80000018` 改为 `0xC`。[调用](../VirtualMac/scripts/build-ipad-vm.sh#L446)只针对 `$VMM_IPADOS14`。
2. **包内 VideoToolbox → 系统 VideoToolboxParavirtualizationSupport**。[旧包检查](../VirtualMac/scripts/audit-ipad-package-stage.sh#L179)用 `otool -L` 要求 16 版保留 `/System/Library/PrivateFrameworks/VideoToolboxParavirtualizationSupport.framework/VideoToolboxParavirtualizationSupport`，排除 `@loader_path/../VideoToolboxParavirtualizationSupport.framework/VideoToolboxParavirtualizationSupport`。弱加载依据是[此前发布核验](#主应用与虚拟机)及[提取脚本注释](../VirtualMac/scripts/build-ipad-videotoolbox.sh#L55)。旧包检查在这里仅比对名称。[转换命令](../VirtualMac/scripts/build-ipad-videotoolbox.sh#L48)显式指定 `VZ_WEAKEN=AppleVA,ColorSync`，与这两条弱加载分开。非 `VZ_MAC` 分支的 [uncache.py](../VirtualMac/vz/uncache.py#L1333)会去除版本层，再按列表弱化。导入表中的[符号弱导入位](../VirtualMac/vz/uncache.py#L1615)也不能证明框架加载类型。

[旧版打包脚本](../VirtualMac/scripts/build-ipad-vm.sh#L195)为多版本包复制两个框架。[15 版两套副本](../VirtualMac/scripts/build-ipad-vm.sh#L508)才改为相邻支持框架。14 版继承旧路径，并[另改安装名](../VirtualMac/scripts/build-ipad-vm.sh#L545)为 `@rpath/VirtualMacVideoToolbox`。[旧安装脚本](../VirtualMac/packaging/DEBIAN/postinst#L217)只在 14、15 上用兼容副本替换视频库。16 版自身安装名预期为 `/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox`，旧 `otool -D` 检查仅覆盖 15 和 14。

本次按 LF 核对视频提取、旧包检查、14 版补丁、转换与字符串工具，均与参考提交 `e1b0e9a` 一致。VM 脚本只比对相关段。未执行旧脚本或重取附件。TSV 无逐条命令，[原附件核验器](../VirtualMac/scripts/audit-release-inputs.py#L39)仅收集包内相对名，不能从记录还原实际命令类型或系统提供方。

#### 视频实物和 20C65 待验

- 先核整包和所选原件，取得完整签名前输入后用 `--inputs` 和 `otool -l` 复核两条命令与安装名。逐符号核 VMM 的导入和包内 VideoToolbox 的导出，尤其是[脚本列出的](../VirtualMac/scripts/build-ipad-videotoolbox.sh#L84) `_VTParavirtualizationHostSessionCreate`、`_VTParavirtualizationHostSessionDeliverMessageFromGuest`、`_VTParavirtualizationHostSessionInvalidate`。脚本对旧支持库的三项 GuestSupport 导出检查不能代替目标系统核验。
- [旧 DSC 审计](../VirtualMac/scripts/audit-ipados-dsc.py#L287)跳过相对依赖及仅有包内候选的导入，容忍缺失的弱库和弱导入。需用 M1 的 **20C65** 分片确认系统支持框架是否存在、安装名、UUID、导出与实际符号需求，并核对同名系统 VideoToolbox、AppleVA、ColorSync。20D67 结果不能代替。
- [应用配置](../VirtualMac/vz/host/VirtualMacApp.m#L4595)受 `VideoToolboxEnabled` 控制，查找设备类并尝试覆盖 `_isSupported`。配置成功、[主应用](../VirtualMac/vz/host/VirtualMac-Standalone.entitlements#L27)和 [VMM](../VirtualMac/vz/patches/vmm.ents.xml#L16)声明 `com.apple.virtualization.avp.videotoolbox` 均不能证明子进程已加载正确映像。真机须分别记录宿主与 VMM 命中的路径、UUID、符号提供方和系统授予，核启动、恢复、开关两态、AVP 会话与实际视频加速。

### 两个服务

原件取自 `B/inputs/macos/22D68__MacOS/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/com.apple.Virtualization.<服务名>.xpc/Contents/`，不在 DSC 内。[VM 脚本](../VirtualMac/scripts/build-ipad-vm.sh) 和 [恢复脚本](../VirtualMac/scripts/build-ipad-installation.sh) 分别处理它们。原始 VMM arm64e 薄片的脚本预期 SHA-256 为 `e96f04f6daf44ecb5199e7c67c458e58a6276606c64e42cf354b9fe4feb188aa`，本轮未拿到原始薄片。两项发布版 `CFBundleVersion` 均为 `104.7.1`，须保留各自的 Info.plist 和资源。

| 目标，相对 P | deb 实测 UUID | 注意事项 |
| --- | --- | --- |
| `VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine` | `BAC451C3-70AB-3259-B77E-91F5673D15E1` | Mach-O 为 iOS，plist 却为 `MacOSX`，`LSMinimumSystemVersion=13.2`。需核对平台元数据与直接派生行为 |
| `Installation.xpc/Contents/MacOS/com.apple.Virtualization.Installation` | `17997C56-236A-33C2-B8DC-760BF72F9F2C` | plist 为 `iPhoneOS`，`MinimumOSVersion=14.5`。强加载 `@loader_path/../Frameworks/InstallationCompat.dylib`，实测有 3 处 MobileDevice 软链接描述和 1 处直接路径 |

deb 中这两个主程序、MobileDevice、InstallationCompat 各自的 `.ipados16` 与无后缀副本逐字节相同。目标路径按 [VZRuntimeEnvironment.h](../VirtualMac/vz/host/VZRuntimeEnvironment.h) 和 [工程生成器](../VirtualMac/scripts/generate-xcode-project.py) 取无后缀名。InstallationCompat 必须由当前目标提供。普通启动与恢复共用同一 VMM。独立版未引用 EventTap 服务。

### 恢复链与 MobileDevice 1857

[analyze-device-support.sh](../VirtualMac/scripts/analyze-device-support.sh) 的原始输入为 `VZ_DEVICE_SUPPORT_DMG` 或 `VZ_DEVICE_SUPPORT_PKG` 二选一。镜像内 `MobileDeviceOnDemand/MobileDeviceOnDemandPackage.pkg` 标识为 `com.apple.pkg.MobileDeviceOnDemand.2050A3n`。`Payload/System/Library/PrivateFrameworks/MobileDevice.framework/Versions/A/MobileDevice` 为普通多架构 Mach-O，包含 i386、x86_64、arm64e，不经过 uncache。

| 阶段 | 实测 SHA-256 |
| --- | --- |
| DMG 内 15,584,912 字节的 pkg | `1b694051f22fdb18c93cf0afc4a7a419153690bc2ff010367f0e4e9ebebfc46e` |
| 原始 MobileDevice 全文件，符合脚本预期 | `ddcfe9a3ca6be0a7f5d2c231eaad086aaecc4aec9ff49f18d6e731aa8d6da89c` |
| 原始 arm64e 薄片，macOS 11.0 最低版本 | `e0feab6331e87fde6c9283cfe18bc38fc66462839b585b12ef9b4434d143483b` |
| deb 的 `MobileDevice.ipados16`，iOS 14.5 最低版本 | `464a15b5b06c594c3f9c9fdc70c79ad10a517d54f4461d9415ecfd649eaebcc3` |

原始和发布两份 arm64e UUID 均为 `CDB25168-FCDA-3FC1-9F16-17E696426070`，各有一处完整的 `/var/run/usbmuxd` C 字符串。发布件未含 `./mux.sock`，原样调用 [补丁脚本](../VirtualMac/vz/patches/patch_mobiledevice_mux.py) 的 `check` 被拒绝。仅在内存调用 `redirect` 后长度仍为 6,664,688 字节，私有路径一次、无系统路径，`check` 通过，未落盘。最终客户端须再执行以下只读检查。

```powershell
python -B -X utf8 VirtualMac/vz/patches/patch_mobiledevice_mux.py --check "Payload/VirtualMac.app/payload/Installation.xpc/Contents/Frameworks/MobileDevice.framework/Versions/A/MobileDevice"
```

| 目标，相对 I | 来源与检查 |
| --- | --- |
| `MobileDevice.framework/Versions/A/MobileDevice` 与 Resources | 保留 `MobileDevice` 和资源入口链接，排除 `Resources/usbmuxd` 及 `MobileDeviceUpdater.app`。核实 `installationhook.m` 在加载前进入 `VZ_RUN_ROOT` |
| `crypto.dylib`、`ssl.dylib`、`TrustEvaluationAgent.framework/TrustEvaluationAgent` | 22D68 DSC 的 `/usr/lib/libcrypto.35.dylib`、`/usr/lib/libssl.35.dylib`、TrustEvaluationAgent。核 ssl 对 crypto、两库对 TrustEvaluationAgent 的相对路径及安装库的预加载 |
| `CoreUtilsCompat.dylib`、`CrashReporterCompat.dylib`、`DiskImagesCompat.dylib`、`CoreServicesCompat.dylib`、`SecurityCompat.dylib` | 发布包内齐全，客户端均强加载。源码位于 `vz/host/` 对应五个 `*_compat.c`，其中 CoreUtils、DiskImages、Security 使用同名 `-iOS.tbd`。现有工程未产出这五项，来源仍需落实 |
| `InstallationCompat.dylib` | 当前工程目标声明[重导出 DiskArbitration](#diskarbitration-重导出离线校验)，16 版客户端还直接依赖系统 DiskArbitration。单独核对 IOKit 和系统库 |

`Install/install-usbmuxd` 使用 Henge 锁定子集。`usb.sock` 负责虚拟 USB，`mux.sock` 负责 USBMux。协议 3 要求 VMM 侧的 LaunchServicesCompat、InstallationCompat 和服务同步。禁止混入旧 hook、Apple usbmuxd、旧 `install/`、启动脚本或部署守护项。真实连接、DFU、配对、握手缓存、通知、恢复成功、取消、异常退出和两端清理仍待真机测试。

## 4. 工程产品、功能缺口与验收边界

### 工程与动态链接

- [工程生成器](../VirtualMac/scripts/generate-xcode-project.py) 负责 arm64 主程序、`Install/install-launcher`、`Install/install-usbmuxd` 和 `Install/install-macos`。arm64e 目标放置 `VZHostCompat.dylib` 到根目录及 `Install/`，`LaunchServicesCompat.dylib`、`MetalCompat.dylib` 到 F，`InstallationCompat.dylib` 到 I。deb 旧库中实测有 `/var/root/VirtualMac` 或 `/var/jb` 引用，参考源码的桥接协议为 2。不可用旧产物覆盖上述目标。两项外部 XPC 的权限另按 `vz/patches/{vmm,installation}.ents.xml` 核对。
- [GitHub runner 镜像清单快照](https://github.com/actions/runner-images/blob/1636eb0bb7fdfea903e4a2897d5ebb2871ac5f39/images/macos/macos-26-arm64-Readme.md) 记录 `20261215.0569.1`，默认 Xcode 26.6 `17F113`。`macos-26` 会滚动更新，未实际进入 runner。之后须记录实际 Xcode、iphoneos 与 macosx SDK 版本，检查 `xcrun --sdk iphoneos --show-sdk-path`、`xcrun --sdk iphoneos --find metal` 和 `metallib` 的结果。旧 `bootstrap.sh` 另选 `ldid-procursus`，不能直接用它改动交接约定的签名工具。
- 两个宿主目标的 [IOKit 清单和检查边界](#iokit-依赖清点与离线校验) 已补充。四份本地 `*-iOS.tbd` 仅声明 `arm64-ios`，未证明 arm64e 重导出可链接。旧兼容库还强引用 `IOKit.framework/Versions/A/IOKit`，必须复查新产物的真实安装名。
- 后续对每个最终 Mach-O 采集 `lipo -archs`、`dwarfdump --uuid`、`otool -l`、`otool -L`、`nm -um` 和导出表，核 arm64/arm64e、iOS 平台 2、最低版本、链式修正、相对加载与重导出。deb 的 14.5 不高于目标，但不会通过 [旧审计脚本](../VirtualMac/scripts/audit-ipados-compatibility.sh) 对 16.2 的严格相等检查。`Virtualization` 仍强引用系统绝对路径的 Hypervisor，需验证同安装名的已加载库是否满足。还要核 DiskImages2、IOUSBHost、SoftLinking、Bom、DiskArbitration 等系统导入。`dynamic_lookup` 和弱依赖需单列。
- 有实际 20C65 DSC 后，可按 [audit-ipados-dsc.py](../VirtualMac/scripts/audit-ipados-dsc.py) 传 `--host-major 16 <DSC> <工作目录> <App目录> <App目录>/payload` 并指定 `VZ_IPSW_TOOL`。它会对包内 Hypervisor 作特例，且不会证明包内符号、`dlopen`、arm64 宿主与 arm64e 动态库能协作。须另核真机加载和系统授予。

### VZHostCompat 双落点与动态加载离线校验

2027-01-01 UTC 增补。**同一个工程产品复制两次，两个宿主分别按包内路径加载。** 安装名是动态库的标识。两个宿主传给 `dlopen` 的都是通过应用根目录定位的文件路径。仓内只核声明，在 repo 和两份只读参考树中均未找到 `VZHostCompat.dylib` 成品。

| 仓内证据 | 核对结果 |
| --- | --- |
| [生成器](../VirtualMac/scripts/generate-xcode-project.py#L69)与[工程源码阶段](../VirtualMac.xcodeproj/project.pbxproj#L1606) | [vzxpchook.m](../VirtualMac/vz/host/vzxpchook.m) 只归 VZHostCompat。[VZPersonaSpawn.c](../VirtualMac/vz/host/VZPersonaSpawn.c) 在 VZHostCompat 和 VirtualMac 各编入一次，安装器不再编入。两份库源码都包含 `VZPersonaSpawn.h` 和 `VZRuntimeEnvironment.h`。主应用编入 `VirtualMacApp.m`、`VZRuntimePaths.m`，安装器编入 `install_macos.m` |
| [库的 Debug 与 Release](../VirtualMac.xcodeproj/project.pbxproj#L1639) | `iphoneos`、最低版本 `16.2`、`arm64e`，继承 `-fblocks`、非 ARC 和禁签名。动态库前缀为空，基址 `@rpath`，`LD_DYLIB_INSTALL_NAME` 为 `@rpath/$(EXECUTABLE_NAME)`，预期展开为 `@rpath/VZHostCompat.dylib`。框架阶段为空，`OTHER_LDFLAGS` 仅 `-Wl,-undefined,dynamic_lookup`，没有重导出 |
| [两个宿主](../VirtualMac/scripts/generate-xcode-project.py#L55) | 均为 `arm64`。VirtualMac 的 `OTHER_LDFLAGS` 依次为 `-Wl,-export_dynamic` 和 `-Wl,-undefined,dynamic_lookup`，install-macos 仅 `-Wl,-export_dynamic`。两者均未在链接阶段加入 VZHostCompat 产品 |
| [两处复制](../VirtualMac.xcodeproj/project.pbxproj#L3022) | VirtualMac 对库目标有一项直接构建依赖。两个 Copy Files 阶段都引用 [Products 中的同一文件](../VirtualMac.xcodeproj/project.pbxproj#L84)，`dstSubfolderSpec = 1`，`dstPath` 分别为空和 `Install`。两份库随各自宿主运行，无独立进程权限 |

#### 两个加载入口

- [主应用](../VirtualMac/vz/host/VirtualMacApp.m#L4492) 在 `loadExtractedFrameworks` 中用 `NSBundle.mainBundle` 的 `pathForResource:@"VZHostCompat" ofType:@"dylib"` 查找应用根部文件。先加载本库，再依次加载 `payload/Frameworks` 中的 vmnet、Hypervisor、ParavirtualizedGraphics 和 Virtualization。用本库句柄 `hook` 查找 `vz_rebind_virtualization` 和 `vz_host_vm_started`。加载失败、重绑定失败或缺少启动通知入口时终止本次启动。
- [运行时根目录](../VirtualMac/vz/host/VZRuntimePaths.m#L23) 取 `NSBundle.mainBundle.bundlePath`，由 `VZPrepareRuntime` 写入 `VZ_RUNTIME_ROOT`，经共享源码的环境变量白名单传给 `Install/install-launcher`。[启动器](../VirtualMac/vz/install/install_launcher.c#L159) 据此定位 `Install/install-macos`，[监督代码](../VirtualMac/vz/install/restore_supervisor.c#L71) 将环境传给安装器。`VZ_RUN_ROOT` 留给临时端点和套接字。
- [安装器](../VirtualMac/vz/install/install_macos.m#L331) 检查 `VZ_RUNTIME_ROOT` 为绝对路径。在该根目录下先拼接 `Install/VZHostCompat.dylib`，再按顺序加载 Hypervisor、ParavirtualizedGraphics 和 Virtualization。[LoadImage](../VirtualMac/vz/install/install_macos.m#L97) 与主应用都使用 `RTLD_NOW | RTLD_GLOBAL`。安装器通过 `RTLD_DEFAULT` 查找 `vz_rebind_virtualization`，加载或重绑定失败即返回错误。源码中的两个入口定义只能说明预期接口，实际导出和符号提供方仍须核对。

#### 旧脚本对照与待验项

[应用脚本](../VirtualMac/scripts/build-ipad-app.sh#L137) 写入 `@executable_path/VZHostCompat.dylib`，[安装脚本](../VirtualMac/scripts/build-ipad-installation.sh#L420) 和 [VM 脚本](../VirtualMac/scripts/build-ipad-vm.sh#L265) 写入 `@rpath/VZHostCompat.dylib`。三段链接命令与固定参考树 `e1b0e9a` 按参数对照，当前都增加了 `VZPersonaSpawn.c`。日常检查只读这三段，旧 VM 脚本的 `payload/bin` 输出不增加第三个落点。发布包两份旧库的 SHA-256 和 UUID 也各不相同，均按[签名前规则](phase4-payload.md#vzhostcompat-双落点与动态加载)排除。

1. **macos-26** 上记录实际 Xcode、iPhoneOS SDK 和链接器版本，核实头文件、两套配置的有效参数、arm64e 链接和复制结果。对两份签名前文件比对全字节并记录 SHA-256、UUID。用 `otool -l` 核各自的 `LC_ID_DYLIB` 和依赖类型，用符号表核本库两个入口的实际可见性、宿主导出及未定义符号。复核两个宿主没有提前链接本库。
2. **20C65 与真机**上分别确认两个 arm64 进程能否载入 arm64e 库、实际命中的路径、系统导入及两种 `dlsym` 查询的符号提供方。另验签名与系统授予、普通启动和恢复。`dynamic_lookup`、SDK 桩及 20D67 的结果都不能证明这些行为。

### NSViewShim 双宿主离线校验

2027-01-01 UTC 增补。**VirtualMac 和 install-macos 各自编入同一份 Objective-C 实现。** 该实现没有独立工程产品或复制位置。两个进程各自加载 [VZHostCompat](#vzhostcompat-双落点与动态加载离线校验)，该库不编入 NSViewShim。生成器与工程先互相比对，再按[离线规则](phase4-payload.md#nsviewshim-双宿主)核两处源码阶段、框架和链接参数。

#### 源码、头文件与工程

[生成器](../VirtualMac/scripts/generate-xcode-project.py#L55)为 [NSViewShim.m](../VirtualMac/vz/host/NSViewShim.m) 和 [NSViewShim.h](../VirtualMac/vz/host/NSViewShim.h) 在 `VirtualMac/vz/host/` 下各建一个 `SOURCE_ROOT` 文件引用。[主程序](../VirtualMac.xcodeproj/project.pbxproj#L2501)和[安装器](../VirtualMac.xcodeproj/project.pbxproj#L1521)的源码阶段各用同一个 `.m` 引用一次，其余 11 个目标不使用它。`.h` 不进入构建阶段。实现和主程序导入 `"NSViewShim.h"`，安装器导入 `"../host/NSViewShim.h"`。共享头只直接导入 `<UIKit/UIKit.h>`。两份调用方都直接引入 Foundation、`objc/runtime.h` 和 `objc/message.h`，主程序还直接导入 UIKit 和 `QuartzCore/CADisplayLink.h`。

两目标的 Debug 与 Release 继承 `iphoneos`、最低版本 `16.2`、非 ARC、`-fblocks` 及禁签名设置，架构均为 `arm64`。以下是工程显式声明。框架引用位于 `SDKROOT/System/Library/Frameworks/`，每个在相应框架阶段普通链接一次。两边均未列出 AppKit。

| 目标 | 框架阶段 | OTHER_LDFLAGS |
| --- | --- | --- |
| [VirtualMac](../VirtualMac.xcodeproj/project.pbxproj#L2582) | AVFAudio、CoreFoundation、CoreImage、Foundation、GameController、Metal、QuartzCore、Security、UIKit、UniformTypeIdentifiers | `-Wl,-export_dynamic` 和 `-Wl,-undefined,dynamic_lookup` |
| [install-macos](../VirtualMac.xcodeproj/project.pbxproj#L1571) | Foundation、Metal、UIKit | 仅 `-Wl,-export_dynamic` |

#### 本地类和接口

| 位置 | 源码能确认的行为 |
| --- | --- |
| [NSView 声明](../VirtualMac/vz/host/NSViewShim.h#L7)和[实现](../VirtualMac/vz/host/NSViewShim.m#L40) | 父类为 `UIView`，实例变量 `CALayer *_appKitLayer`。`BOOL wantsLayer` 的 setter 忽略参数，getter 返回 YES。`layer` 为 `nonatomic, retain`。设置同一层直接返回，否则移除并释放旧层，保留新层、按 bounds 设置 frame，挂至父类提供的层。读取时回退至 `[super layer]`，`dealloc` 释放持有的层 |
| `window` 与布局 | 优先返回 `[super window]`，否则遍历连接的 UIWindowScene，返回遇到的首个关键窗口或 nil。`layoutSubviews` 先调用父类，再同步层尺寸并按选择子调用 `layout`。本类的 `layout` 为空 |
| [UIWindow (VZAppKitOcclusion)](../VirtualMac/vz/host/NSViewShim.m#L103) | 分类的 `- (NSUInteger)occlusionState` 在窗口隐藏或 `gVZSuppressFrameRequests` 为真时返回 0，否则返回 2。`void VZSetNSViewFrameRequestsSuppressed(BOOL suppressed)` 写入这个静态变量 |
| [四个通知常量](../VirtualMac/vz/host/NSViewShim.h#L22) | `FOUNDATION_EXPORT NSString *const` 声明，定义值分别与标识符同名。逐项核 `NSApplicationWillTerminateNotification`、`NSWindowDidBecomeKeyNotification`、`NSWindowDidChangeOcclusionStateNotification`、`NSWindowDidResignKeyNotification` |
| [两个 CGS 函数](../VirtualMac/vz/host/NSViewShim.m#L18) | 仅在实现文件定义 `uint32_t CGSMainConnectionID(void)` 和 `int CGSActuateDeviceWithPattern(uint32_t, uint64_t, uint32_t, uint64_t)`，均返回 0。后者忽略参数，不能据此认定存在真实触觉反馈 |

#### 两个宿主的调用点

- 主程序加载并重绑定框架后进入 [installFramebufferTrace](../VirtualMac/vz/host/VirtualMacApp.m#L4391)。它与 [prepareFramebuffer](../VirtualMac/vz/host/VirtualMacApp.m#L5018) 分别用 `objc_getClass("_VZFramebufferView")` 查询类。准备阶段通过主线程入口执行，取首个帧缓冲，检查类后调用 `VZSetNSViewFrameRequestsSuppressed(NO)`，以 `initWithFrame:` 创建视图。只把取出的 `layer` 插入 `container.layer`，设置 `setFramebuffer:` 并按需调用 `layout`。源码注释提示 AppKit 布局风险，未将私有视图作为 UIKit 子视图插入。
- [启动完成回调](../VirtualMac/vz/host/VirtualMacApp.m#L5343)在成功分支调度 [activateFramebuffer](../VirtualMac/vz/host/VirtualMacApp.m#L5110)。视图和帧缓冲均存在时再次传 `NO`，随后按选择子调用 `viewDidMoveToWindow` 和 `layout`。**两个调用都是 NO。** 静态标志初值为假。头注释描述启动前抑制请求，当前两个宿主都没有传 YES 的调用。[宿主库暂存帧消息](../VirtualMac/vz/host/vzxpchook.m#L567)另有逻辑，不能由窗口状态推断首帧时序。
- [安装器 main](../VirtualMac/vz/install/install_macos.m#L368) 在检查 MobileDevice 路由后、加载 `Install/VZHostCompat.dylib` 及框架前，用 `class_getName(class_getSuperclass([NSView class]))` 和 `class_getInstanceSize([NSView class])` 打印 `FAKE_CLASS`。没有断言父类或实例大小，也没有调用帧请求开关。

#### 来源与待验证项

本轮将两份 shim 文件按 LF 归一后与固定提交 `e1b0e9a` 比对，内容一致。两处头引用、主程序两次查类及两次传 NO、安装器两处类查询也与参考源码对应。按参数对照[旧应用脚本](../VirtualMac/scripts/build-ipad-app.sh#L108)和[旧安装脚本](../VirtualMac/scripts/build-ipad-installation.sh#L434)，应用链接段增加 CoreFoundation、`VZRuntimePaths.m`、`VZPersonaSpawn.c`，安装器段未变。旧脚本还将共享实现用于 `restore_image_probe.m` 和 [objc_methods.m](../VirtualMac/scripts/build-ipad-vm.sh#L262)，这两个开发探针均不在 13 个目标内。只比对文本，未执行脚本。

1. **macos-26** 上另记实际 Xcode、iPhoneOS SDK 和链接器版本。核 UIKit、Foundation、QuartzCore 与 Objective-C 运行时头及传递声明，特别是 `UIView.layer` 与本地可写属性、分类和全局符号的冲突。安装器没有显式列出 QuartzCore，需单独核有效参数、自动链接和诊断。对两个真实可执行文件分别核加载命令、Objective-C 类和元类、分类、通知常量与 CGS 函数的保留及导出，再核实际 Virtualization 映像的 AppKit 依赖和弱导入绑定需求。
2. **20C65 和真机**上分别记录两进程加载前后的类注册、同名冲突和符号提供方，核 `UIView → NSView` 及框架中 `VZVirtualMachineView`、`_VZFramebufferView` 的实际继承、实例大小、成员偏移和方法类型编码。单条诊断日志无法证明布局兼容。另验主程序关键窗口、遮挡、布局、首帧更新和输入，以及安装器加载、恢复和退出。SDK 声明和 20D67 结果均不能替代这些验证。

### IOKit 依赖清点与离线校验

2027-01-01 UTC 增补。**仓内能确认两份源码怎样使用 IOKit，以及两个目标怎样声明链接。实际 iPhoneOS SDK 是否提供所需声明和导出仍待验证。** [逐接口清单](phase4-iokit.tsv) 按源码和符号列出 31 行，去重后 29 个接口。两份源码共用 `IOServiceOpen` 和 `IORegistryEntryGetName`。这份清单不增加[签名前输入](phase4-payload.md)。

#### 仓内源码和头文件

两份源码都直接包含 `<IOKit/IOKitLib.h>`，没有直接包含其他 IOKit 头。核对固定的 VirtualMacOniPad 参考树时，两份上游文件都有这个包含指令和相应接口名。当前两份源码各多引入一个本地 `VZRuntimeEnvironment.h`。repo、VirtualMacOniPad 和 Henge 中均未找到 `IOKitLib.h` 或 `IOKit.tbd`。本地 CoreUtils、DiskArbitration、DiskImages 和 Security 四份桩都不提供 IOKit。

| 直接包含或导入范围 | 文件名，系统头相对搜索根 |
| --- | --- |
| 两份共有的仓内头 | [VZRuntimeEnvironment.h](../VirtualMac/vz/host/VZRuntimeEnvironment.h)、[usb_restore_bridge.h](../VirtualMac/vz/host/usb_restore_bridge.h)，均在源文件同目录 |
| 两份共有的系统头 | `IOKit/IOKitLib.h`、`CoreFoundation/CoreFoundation.h`、`dispatch/dispatch.h`、`dlfcn.h`、`errno.h`、`pthread.h`、`stdarg.h`、`stdio.h`、`stdlib.h`、`string.h`、`sys/socket.h`、`sys/un.h`、`unistd.h` |
| [vmmhook.m](../VirtualMac/vz/host/vmmhook.m#L11) 另用，共 28 个直接头 | `objc/message.h`、`objc/runtime.h`、`stdint.h`、`fcntl.h`、`limits.h`、`mach-o/dyld.h`、`mach-o/loader.h`、`mach/mach_time.h`、`ptrauth.h`、`sys/mman.h`、`sys/stat.h`、`sys/sysctl.h`、`sys/uio.h` |
| [installation_usb_shim.m](../VirtualMac/vz/host/installation_usb_shim.m#L9) 另用，共 17 个直接头 | `CoreFoundation/CFPlugInCOM.h`、`stdbool.h` |

两边的 IOKit 相关类型包括 `io_service_t`、`io_connect_t`、`io_name_t`，签名还用到 `kern_return_t`、`mach_port_t`、`task_port_t` 和 CoreFoundation 类型。安装侧另用 `io_object_t`、`io_iterator_t`、`io_registry_entry_t`、`IONotificationPortRef`、`IOOptionBits`、`IOReturn`、`IOServiceMatchingCallback`、`IOServiceInterestCallback`、`IOAsyncCallback1`，以及 `boolean_t`、`mach_timespec_t`、`dispatch_queue_t` 等。安装侧使用 `IO_OBJECT_NULL`、`kIOReturnBadArgument`、`kIOReturnNoDevice`、`kIOReturnNoMemory`、`kIOReturnNoResources`、`kIOReturnNotFound`、`kIOReturnNotResponding`、`kIOReturnUnsupported`。传给 `IONotificationPortCreate` 的是 `MACH_PORT_NULL`。`kIOMainPortDefault`、`kIOMasterPortDefault` 和 `kIOUSBTransactionTimeout` 只见于注释。

#### 接口和声明来源

清单的 `sdk-needed` 表示源码依赖 SDK 头或其传递包含提供声明，`local-extern` 表示安装侧自行声明。`direct_caller` 列出直接调用原函数的封装函数。`wrapper_signature` 仅记录仓内拦截函数的返回和参数类型。两列的 `-` 分别表示没有直接调用或没有拦截。拦截表引用原符号地址，即使没有直接调用也要核验符号。

| 源码和用法 | 接口 |
| --- | --- |
| [VMM](../VirtualMac/vz/host/vmmhook.m#L2821) 同时调用和拦截 4 项 | `IOServiceMatching`、`IOServiceNameMatching`、`IOServiceGetMatchingService`、`IOServiceOpen` |
| VMM 只直接调用 2 项 | `traced_IOServiceOpen` 还调用 `IOObjectGetClass`、`IORegistryEntryGetName` |
| [安装侧](../VirtualMac/vz/host/installation_usb_shim.m#L940) 同时调用和拦截 21 项中的匹配、通知和迭代 | `IOServiceAddMatchingNotification`、`IOServiceGetMatchingServices`、`IONotificationPortSetDispatchQueue`、`IOIteratorNext`、`IOServiceAddInterestNotification` |
| 同上，对象及注册表 | `IOObjectRetain`、`IOObjectRelease`、`IOObjectConformsTo`、`IORegistryEntryCreateCFProperties`、`IORegistryEntryCreateCFProperty`、`IORegistryEntryGetName`、`IORegistryEntryGetRegistryEntryID`、`IORegistryEntryGetParentEntry` |
| 同上，服务、连接及电源 | `IOServiceOpen`、`IOServiceClose`、`IOServiceWaitQuiet`、`IOConnectCallMethod`、`IOConnectCallScalarMethod`、`IOConnectCallAsyncMethod`、`IOConnectCallAsyncScalarMethod`、`IOAllowPowerChange` |
| [安装侧拦截表](../VirtualMac/vz/host/installation_usb_shim.m#L1779) 另有 3 项没有直接调用原函数 | `IORegistryEntryGetNameInPlane` 转到本地 `shim_IORegistryEntryGetName`。`IORegisterForSystemPower` 使用通知端口。`IOCreatePlugInInterfaceForService` 对非模拟服务通过 `dlsym(RTLD_NEXT, …)` 查原函数 |
| 安装侧只直接调用 1 项 | `shim_IORegisterForSystemPower` 使用 `IONotificationPortCreate` |

[安装侧本地声明](../VirtualMac/vz/host/installation_usb_shim.m#L38) 包括 `IOCreatePlugInInterfaceForService`、`IORegisterForSystemPower`、`IOAllowPowerChange` 三个 `extern`。同处自定义 `IOCFPlugInInterface`，使用 `IUNKNOWN_C_GUTS`、版本、修订号和 `Probe`、`Start`、`Stop` 函数指针。[插件加载处](../VirtualMac/vz/host/installation_usb_shim.m#L1735) 还对 `/System/Library/Extensions/IOUSBHostFamily.kext/PlugIns/IOUSBLib.bundle/IOUSBLib` 做 `dlopen`，在该句柄查 `IOUSBLibFactory`。这个工厂、注册表字符串、VMM 的 IOUSBHost 类名和 IOSurface 函数不计入 29 个 IOKit 接口。

#### 当前工程链接声明

[生成器](../VirtualMac/scripts/generate-xcode-project.py#L71) 和[生成工程](../VirtualMac.xcodeproj/project.pbxproj#L1714) 的 Debug、Release 都以 `iphoneos` 为 SDK 和支持平台，最低版本 `16.2`。两项均为 `arm64e` 动态库，各自的源码阶段编入对应文件一次。两个框架阶段分别以普通链接方式引用同一 `SDKROOT/System/Library/Frameworks/IOKit.framework`，没有 `Weak` 标记。两目标的 `OTHER_LDFLAGS` 均含 `-Wl,-undefined,dynamic_lookup`，另有下表的一项重导出。

| 目标及源码 | 框架阶段 | 另一个链接参数 |
| --- | --- | --- |
| `LaunchServicesCompat` · `vmmhook.m` | AVFAudio、CoreFoundation、Foundation、IOKit、Metal | `-Wl,-reexport_framework,CoreServices` |
| `InstallationCompat` · `installation_usb_shim.m` | CoreFoundation、IOKit | `-Wl,-reexport_library,$(SRCROOT)/VirtualMac/vz/host/DiskArbitration-iOS.tbd` |

[旧 VM 脚本](../VirtualMac/scripts/build-ipad-vm.sh#L281) 和[旧安装脚本](../VirtualMac/scripts/build-ipad-installation.sh#L315) 的对应段均写有 `-framework IOKit`。旧 VM 脚本还显式列出 `-framework CoreServices`。这些仅作来源对照，未执行。两个目标都不重导出 IOKit，也不使用旧系统的 IOKit14Compat 或 IOKit15Compat。

#### 离线复验和 macos-26 待验项

在 `repo` 运行以下命令。[源码检查](../VirtualMac/scripts/validate-iokit.py) 和[工程检查](../VirtualMac/scripts/validate-payload.py) 也由 `validate-standalone.py` 调用。检查按当前源码写法读取直接头、标识符、封装签名和调用、拦截配对、本地声明及插件查找，沿实际构建阶段核对框架与源码。合成测试在内存中改清单、源码或工程对象，覆盖逐项缺失、误用日志或注释、声明及调用错配、弱链接、重复引用、错误路径、架构和重导出。静态匹配不展开完整预处理条件，不解析外部 SDK。

```powershell
python -B -X utf8 VirtualMac/scripts/validate-payload.py
python -B -X utf8 VirtualMac/scripts/test-payload.py IOKitTests -v
```

1. **macos-26 的实际 SDK**。记录 runner 镜像、Xcode 版本、`xcrun --sdk iphoneos --show-sdk-version` 和 `xcrun --sdk iphoneos --show-sdk-path` 的真实结果。在该路径下分别查 `System/Library/Frameworks/IOKit.framework/Headers/IOKitLib.h` 和 `usr/include/IOKit/IOKitLib.h`，记录实际命中路径、传递头、类型、回调、常量及 iOS 可用性。对照清单核 26 个不同的 `sdk-needed` 名称，并复查 3 个本地声明和插件布局有无冲突。缺头时先确认合法来源或适配方案。
2. **链接桩与产物**。核同一 SDK 的 `System/Library/Frameworks/IOKit.framework/IOKit.tbd`、设备目标、安装名、导出与重导出。按清单逐符号核对 29 项，记录缺项和解析来源。另核两份新库的实际架构、加载命令和未定义符号，特别是旧件的 `Versions/A/IOKit` 路径。仅有 `dynamic_lookup` 或框架引用不能证明 arm64e 链接和运行时解析成功。
3. **20C65 与真机**。另在目标系统核对实际提供方、插件路径及工厂、拦截生效、通知与恢复行为。SDK 文件存在、声明匹配、设备导出和运行结果需分别取证。

### DiskArbitration 重导出离线校验

2027-01-01 UTC 增补。**仓内的桩只声明 `arm64-ios`，InstallationCompat 要求 `arm64e`。这两项分别核验，实际链接结果待测。** [DiskArbitration-iOS.tbd](../VirtualMac/vz/host/DiskArbitration-iOS.tbd) 按 LF 归一后与 VirtualMacOniPad 固定提交 `e1b0e9a` 中的原文件一致，SHA-256 为 `bc696ce550bf417b5140938e150e8c13c53063d3b8e88913989f26dc4dbf8475`。这个哈希记录此次来源比对。日常校验直接读字段，不依赖参考仓。

| 仓内证据 | 约定 |
| --- | --- |
| 桩格式与架构 | `!tapi-tbd`，`tbd-version: 4`，当前版本和兼容版本均为 `1`。顶层 `targets` 和唯一 `exports` 组的 `targets` 都只含 `arm64-ios` |
| 桩的系统安装名 | `/System/Library/PrivateFrameworks/DiskArbitration.framework/DiskArbitration` |
| 桩的 4 个符号 | `_DADiskCreateFromBSDName`、`_DADiskMountWithArguments`、`_DASessionCreate`、`_DASessionSetDispatchQueue` |
| [生成器](../VirtualMac/scripts/generate-xcode-project.py#L162)和[工程文件引用](../VirtualMac.xcodeproj/project.pbxproj#L498) | `Sources and Resources` 中只有一个 `PBXFileReference`，类型 `sourcecode.text-based-dylib-definition`，`SOURCE_ROOT` 相对路径 `VirtualMac/vz/host/DiskArbitration-iOS.tbd`。桩仅供链接参数引用，不作为编译、普通框架链接或复制阶段的文件 |
| [InstallationCompat 两套配置](../VirtualMac.xcodeproj/project.pbxproj#L1733) | iPhoneOS 16.2、`arm64e`。编入 `installationhook.m` 和 `installation_usb_shim.m`，普通链接 CoreFoundation 和 IOKit。`OTHER_LDFLAGS` 依次为 `-Wl,-undefined,dynamic_lookup` 和 `-Wl,-reexport_library,$(SRCROOT)/VirtualMac/vz/host/DiskArbitration-iOS.tbd`。本库安装名展开为 `@rpath/InstallationCompat.dylib` |

[旧安装脚本的 16 版路径](../VirtualMac/scripts/build-ipad-installation.sh#L315) 也使用这份桩。[安装服务](../VirtualMac/scripts/build-ipad-installation.sh#L368) 经 `@loader_path/../Frameworks/InstallationCompat.dylib` 加载本库，[16 版 MobileDevice](../VirtualMac/scripts/build-ipad-installation.sh#L193) 则直接引用上述系统安装名。`diskarbitration15_compat.c` 和客户端转向 `@loader_path/../../../InstallationCompat.dylib` 属于旧 15 版分支。旧脚本只供对照，未执行。

[离线复验](phase4-payload.md#installationcompat-与-diskarbitration) 覆盖这份桩、工程和可选的签名前库。仍需分别取证。

1. **macos-26** 上记录实际 Xcode、iPhoneOS SDK 和链接器版本，核两套配置的有效架构、展开路径及链接器对 `arm64-ios` 桩的诊断。取得真实 `arm64e` 产物后用 `otool -l` 区分本库的 `LC_ID_DYLIB` 和系统库的 `LC_REEXPORT_DYLIB`，再核未定义符号与重导出解析。仅有 `dynamic_lookup` 或 `otool -L` 中的路径不足以确认重导出。
2. **20C65 和真机**上核系统映像的实际安装名、4 个符号及其提供方，复验安装服务和 MobileDevice 两条加载路径与恢复行为。桩中的列表不能证明设备导出或调用成功。

### PVG 着色器离线校验

2027-01-01 UTC 增补。**iPadOS 16 只选 PVG 框架内的 `default.metallib`。** [发布证据第 46 行](phase4-release.tsv#L46)记录该库为 19,635 字节，SHA-256 为 `85c7fa62f78d165b93b01dba3b6a1b23e496ac0a474e9fed6cf13ebe96481dd9`。没有发布时的构建记录，不能从参考源码和旧命令推定附件的实际编译参数。本轮没有取得 deb、AIR 或 metallib 文件，没有运行旧脚本或 Metal 工具。

#### 源码与资源绑定

[着色器源码](../VirtualMac/vz/shaders/pvg_display.metal) 按 LF 归一后为 2,616 字节，SHA-256 为 `f6eb7bc103df328e96887e5fd7db50036b50c35eded967cb4ff7090e1dd6af58`，与参考提交 `e1b0e9a` 中的原始文件一致。源码包含 `<metal_stdlib>`，使用 `metal` 命名空间。注释说明重建依据是 22D68 原始 macOS 库的 AIR 和反射信息。本次只核对源码，未独立取得该原件或反射数据。

| 阶段与入口 | 参数与处理 |
| --- | --- |
| kernel · `BlitInRGB_2P_XR10_A8` | `texture2d<half>` 槽 0、1 读颜色和透明度，槽 2 写 `half4(color.rgb, alpha.r)`。两个 `uint2` 分别绑定 `thread_position_in_grid` 和未使用的 `threads_per_grid` |
| kernel · `BlitOutRGB_2P_XR10_A8` | `texture2d<half>` 槽 0 读，槽 1 写 RGB 和零，槽 2 写 `color.aaaa`。索引为 `uint2` 的 `thread_position_in_grid` |
| vertex · `displayPresentVertex` | 以 `uint vertexID [[vertex_id]]` 取常量缓冲 0 的 `float4` 位置和 1 的 `float2` 纹理坐标，输出 `PGDisplayVertexOutput`，位置带 `[[position]]` |
| fragment · `displayPresentFragment` | 以顶点输出为 `stage_in`，从纹理 0 的 `texture2d<float>` 采样，返回 `float4` |
| fragment · `displayPresentFragmentWithGammaTableAndColorMatrix` | 同样取纹理 0，另从纹理 1 的 `texture1d_array<float>` 按 RGB 分别查第 0、1、2 层的红通道，补 1，左乘缓冲 0 中的 `float4x3 colorMatrix`，输出 alpha 为 1 |

两片元入口使用的 `displaySampler` 和查表用的 `gammaSampler` 均为归一化坐标、边缘钳制、线性过滤。现有 [MetalCompat](#metal-框架重导出离线校验)、MetalSerializer 和着色器分别核验。原生触控检查的是 PVG **框架可执行文件**，其哈希差异仍保留。

#### 旧脚本对照

[VM 脚本第 222 至 250 行](../VirtualMac/scripts/build-ipad-vm.sh#L222)按 LF 归一后与固定参考提交对应段一致。`OUT` 为 `$VZ_BUILD_ROOT/ipad-vm`，`PVG_RESOURCES` 为 `$OUT/payload/Frameworks/ParavirtualizedGraphics.framework/Versions/A/Resources`。脚本先把原来的 `default.metallib` 复制为 `default.macos.metallib`，随后三组命令都用 `xcrun --sdk iphoneos metal`、表中两个参数及 `-ffast-math -c "$VZ_REPO_ROOT/vz/shaders/pvg_display.metal" -o "$OUT/<AIR>"`，再用 `xcrun --sdk iphoneos metallib "$OUT/<AIR>" -o "$PVG_RESOURCES/<库>"`。

| 分支 | 编译参数 | AIR | 库 |
| --- | --- | --- | --- |
| 16 | `-std=metal3.0 -mios-version-min="$VZ_IPADOS_MIN_VERSION"` | `pvg_display.air` | `default.metallib` |
| 15 | `-std=ios-metal2.4 -mios-version-min=15.0` | `pvg_display.ipados15.air` | `default.ipados15.metallib` |
| 14 | `-std=ios-metal2.3 -mios-version-min=14.5` | `pvg_display.ipados14.air` | `default.ipados14.metallib` |

当前 [common.sh](../VirtualMac/scripts/lib/common.sh#L5) 默认 `16.2`，允许 `14.5`、`15.0`、`16.2`。参考提交默认 `14.5`，只列 `14.5` 和 `15.0`。该变量可由环境指定，脚本还可在检查后读取 `.env`。离线检查只读声明。表中 16 表示库的选用分支，不能据此给已发布的库填写最低系统版本，也不能套用框架 Mach-O 的 14.5。

#### 运行时选择与待验项

[LaunchServicesCompat 中的版本判断](../VirtualMac/vz/host/pvg_trace.m#L63)初值为 16，查询 `kern.osproductversion` 成功时取主版本。14 选 `default.ipados14`，其余小于 16 的版本选 `default.ipados15`，16 及以上选 `default`。[构造函数](../VirtualMac/vz/host/pvg_trace.m#L1337)在 16 上受 `PVG_TRACE` 控制。[ProbeMetalLibrary](../VirtualMac/vz/host/pvg_trace.m#L1267) 按 `_PGDevice` 所在包查找对应的 `metallib`。[回退加载](../VirtualMac/vz/host/pvg_trace.m#L1113)先试预读数据，查 URL 时先找当前进程的主包，再找传入的包。[应用启动设置](../VirtualMac/vz/host/VirtualMacApp.m#L5199)包含 `PVG_TRACE` 和 `PVG_METALLIB_FALLBACK`。这不能证明钩子已安装或运行时一定命中[指定文件](phase4-payload.md#pvg-着色器)。

1. **macos-26** 上另记 runner 镜像、实际 Xcode 与 iPhoneOS SDK 版本及路径，检查 `xcrun --sdk iphoneos --find metal` 和 `xcrun --sdk iphoneos --find metallib` 的结果及工具版本。将来如获授权重建，须记录生效的最低版本、语言标准、工具诊断、AIR 与库的大小和哈希，再核平台、函数和资源绑定。重建件不能直接替换固定发布件。
2. **20C65 和 M1 真机**上另核进程环境、实际系统版本和包路径、预读与回退加载结果、五个函数查找及计算和渲染管线创建。实测颜色和透明度双向转换、普通显示与伽马查表和颜色矩阵路径、首帧及持续刷新。工具可用、`MTLB` 文件头、静态哈希和 20D67 的结果均不能证明 20C65 上显示正常。

### Metal 框架重导出离线校验

2027-01-01 UTC 增补。**MetalCompat 的框架阶段只有 Foundation。重导出 Metal 靠链接参数。** 当前仓库和两份固定参考源码树均未找到 `Metal.h`、`Metal.tbd` 或 `MetalCompat.dylib` 成品。以下是仓内声明和[签名前约定](phase4-payload.md#metalcompat-与-metal)，没有实测 SDK 或设备导出。

| 仓内证据 | 核对结果 |
| --- | --- |
| [生成器](../VirtualMac/scripts/generate-xcode-project.py#L77)和[源码阶段](../VirtualMac.xcodeproj/project.pbxproj#L1898) | 仅 MetalCompat 编入 [native_bc_texture_support.m](../VirtualMac/vz/host/native_bc_texture_support.m) 和 [metalshim.m](../VirtualMac/vz/host/metalshim.m)，各一次。二者在 `VirtualMac/vz/host/`，均导入 [native_bc_texture_support.h](../VirtualMac/vz/host/native_bc_texture_support.h)。该头和 `metalshim.m` 都直接导入 `<Foundation/Foundation.h>`、`<Metal/Metal.h>` |
| [两项本地定义](../VirtualMac/vz/host/metalshim.m#L80) | `MTLCopyAllDevices` 从 `MTLCreateSystemDefaultDevice()` 取得设备，返回保留的单元素数组或空数组。`MTLSetShaderCachePath` 是空操作。[初始化函数](../VirtualMac/vz/host/metalshim.m#L475) 也调用默认设备接口。本地定义和系统转发的符号分开核验 |
| BC 纹理接口 | 头中声明 `VZInstallNativeBCTextureSupport`、`VZNativeBCTextureSupportInstalled`、`VZIsBCPixelFormat`、`VZBCValidationSurrogate`，由 `native_bc_texture_support.m` 定义，`metalshim.m` 调用。`VZ_METAL_BC_SUPPORT` 是运行时标记。可选的 `MSHookFunction` 通过进程内查找，不据此新增库或认定 BC 可用 |
| [两套配置](../VirtualMac.xcodeproj/project.pbxproj#L1934) | Debug 和 Release 均为 `iphoneos`、最低版本 `16.2`、`arm64e` 动态库，继承非 ARC 和禁签名设置。前缀为空，基名 `@rpath`，`LD_DYLIB_INSTALL_NAME` 为 `@rpath/$(EXECUTABLE_NAME)`，展开为 `@rpath/MetalCompat.dylib`。`OTHER_LDFLAGS` 仅 `-Wl,-reexport_framework,Metal`，无 `dynamic_lookup` 或本地桩 |
| [SDK 框架引用](../VirtualMac.xcodeproj/project.pbxproj#L1526) | Foundation 和 Metal 各有一个 `SDKROOT` 下的 `System/Library/Frameworks/<名称>.framework` 引用。MetalCompat 普通链接 Foundation。`VirtualMac`、`install-macos`、`LaunchServicesCompat` 各普通链接一次 Metal，均无弱链接标记。这三处不能替代 MetalCompat 的重导出 |

[旧 VM 脚本](../VirtualMac/scripts/build-ipad-vm.sh#L272) 将两份源码链接到 `$VMM_FRAMEWORKS/MetalCompat.dylib`，安装名为 `@rpath/MetalCompat.dylib`。VMM 引用本库的相对名见[路径核验](#vmm-到-metalcompat-的旧脚本相对路径)。`MetalSerializer.framework` 和 `default.metallib` 是独立图形输入，均不提供这里要求的 Metal 重导出。

1. **macos-26** 上记录实际 Xcode、iPhoneOS SDK 和链接器版本。在 SDK 的 `System/Library/Frameworks/Metal.framework/` 下核 `Headers/Metal.h`、传递声明、`Metal.tbd`、设备架构、系统安装名、默认设备接口及两项本地定义有无冲突。复查 Foundation、两套配置的有效链接参数和 arm64e 链接诊断。对真实产物用 `otool -l` 区分库自身安装名、普通加载和重导出，再核 VMM 的引用类型、导入及本库实际导出表。
2. **20C65 和真机**上另核系统 Metal 的真实安装名、导出及符号提供方。逐项复核 VMM 通过 MetalCompat 解析本地入口和其余 Metal 导入的结果，验证实际加载、设备枚举、图形显示与可选 BC 行为。不能用 20D67 或 SDK 桩代替目标系统验证。

### VMM 到 MetalCompat 的旧脚本相对路径

2027-01-01 UTC 增补。**两个旧路径审计都读取无后缀 VMM。** 把审计结果关联到 iPadOS 16 的依据是构建脚本中的保存顺序、旧包中的文件比较，以及[发布证据第 89、90 行](phase4-release.tsv#L89)一致的长度、SHA-256 和 UUID。按 LF 归一后，以下 VM 脚本相关段及整份旧包审计与固定参考提交 `e1b0e9a` 一致。本轮只读取文本。

| 环节 | 旧脚本的依据 |
| --- | --- |
| 共享目录 | [路径定义](../VirtualMac/scripts/build-ipad-vm.sh#L10)中 `VMM_FRAMEWORKS="$FRAMEWORKS"`，即 `$PAYLOAD/Frameworks`。VMM 可执行文件在 `$PAYLOAD/VirtualMachine.xpc/Contents/MacOS/` 下。`@loader_path` 从这个目录上溯三级到 `payload/`，再进入共享目录 |
| 改写 | [平台标记后](../VirtualMac/scripts/build-ipad-vm.sh#L317)，同一条 `install_name_tool` 命令的[一对参数](../VirtualMac/scripts/build-ipad-vm.sh#L332)把 `/System/Library/Frameworks/Metal.framework/Versions/A/Metal` 改为 `@loader_path/../../../Frameworks/MetalCompat.dylib`。[末尾操作对象](../VirtualMac/scripts/build-ipad-vm.sh#L380)为 `"$VMM_BIN"`。下一对 CoreServices 参数另指向 LaunchServicesCompat |
| 保存 16 版 | [保存段](../VirtualMac/scripts/build-ipad-vm.sh#L404)先将已改写的无后缀 VMM 复制到 `$VMM_BIN.ipados16`，随后才从同一无后缀文件复制出 15 版并对旧变体继续改写。[脚本尾部](../VirtualMac/scripts/build-ipad-vm.sh#L622)的共享依赖循环用 `otool -L "$VMM_BIN"` 和 `grep -Fq "$dependency"` 检查相对名，缺项则失败 |
| 旧包审计 | [检查共享库和 VMM 文件](../VirtualMac/scripts/audit-ipad-package-stage.sh#L31)，要求 16 版文件存在且不是符号链接。[逐字节比较](../VirtualMac/scripts/audit-ipad-package-stage.sh#L163)要求 `cmp -s "$VMM" "$VMM_IPADOS16"` 成功。[第二个循环](../VirtualMac/scripts/audit-ipad-package-stage.sh#L282)前排除旧的 `@loader_path/../Frameworks/`，再用 `otool -L "$VMM"` 查同一共享路径 |

旧循环只查固定子串。[原附件检查](../VirtualMac/scripts/audit-release-inputs.py#L39)汇总多类命令中的相对依赖，两张 TSV 也没有保存逐条命令。以上证据不足以指定 VMM 到 MetalCompat 的加载类型。MetalCompat 自身向系统 Metal 的重导出另验。保留[签名前实物检查](phase4-payload.md#metalcompat-与-metal)，取得真实文件后还须用 `otool -l` 复核加载类型、导入和提供方。

### CoreServices 框架重导出离线校验

2027-01-01 UTC 增补。**VMM 通过 LaunchServicesCompat 使用 CoreServices。工程只在链接参数里指定 CoreServices。** [旧 VM 脚本的无后缀库](../VirtualMac/scripts/build-ipad-vm.sh#L281) 额外列出 `-framework CoreServices`，同时也有 `-Wl,-reexport_framework,CoreServices`。该段按 LF 归一后与固定参考提交 `e1b0e9a` 一致。日常校验只读脚本文本，分别核对这两套声明。两套写法能否得到相同的加载命令需用真实产物确认。

| 仓内证据 | 核对结果 |
| --- | --- |
| [生成器](../VirtualMac/scripts/generate-xcode-project.py#L74)和[源码阶段](../VirtualMac.xcodeproj/project.pbxproj#L1776) | `VirtualMac/vz/host/` 下的 `lsshim.m`、`vmmhook.m`、`VZNativeTouchBackend.m`、`pvg_trace.m` 各编入 LaunchServicesCompat 一次，其他目标不编入这四份源码 |
| [本地入口](../VirtualMac/vz/host/lsshim.m#L8) | 直接导入 `<CoreFoundation/CoreFoundation.h>`。本地 C 定义 `int _LSApplicationCheckIn(void *a, void *b, void *c, void *d)` 忽略四个参数并返回 0。与参考提交相比只删去一行旧部署注释。注释对 macOS 和 iOS 符号的描述未在 20C65 上核实，四指针写法不能证明私有 ABI 匹配 |
| 其余三个编译单元 | [vmm_xpc_main](../VirtualMac/vz/host/vmmhook.m#L3063) 调用 [VZNativeTouchBackendInstall](../VirtualMac/vz/host/VZNativeTouchBackend.m#L34)，另有 [InstallPVGTrace 构造函数](../VirtualMac/vz/host/pvg_trace.m#L1337)。保留 VMM 侧 [IOKit 检查](#iokit-依赖清点与离线校验)和 USB 桥协议 3。入口存在不能证明触控、跟踪或恢复可用 |
| [Debug 和 Release](../VirtualMac.xcodeproj/project.pbxproj#L1855) | `iphoneos`、最低版本 `16.2`、`arm64e` 动态库。继承 `-fblocks`、非 ARC 和禁签名设置。可执行文件前缀为空，安装名基址 `@rpath`，`LD_DYLIB_INSTALL_NAME` 为 `@rpath/$(EXECUTABLE_NAME)`，预期展开为 `@rpath/LaunchServicesCompat.dylib` |
| [框架阶段](../VirtualMac.xcodeproj/project.pbxproj#L1822)与链接参数 | AVFAudio、CoreFoundation、Foundation、IOKit、Metal 各普通链接一次，文件引用均位于 `SDKROOT` 的 `System/Library/Frameworks/`。工程没有单独的 CoreServices 框架引用或本地桩。`OTHER_LDFLAGS` 依次且仅为 `-Wl,-undefined,dynamic_lookup` 和 `-Wl,-reexport_framework,CoreServices` |

[VMM 路径改写](../VirtualMac/scripts/build-ipad-vm.sh#L335)把原 `/System/Library/Frameworks/CoreServices.framework/Versions/A/CoreServices` 改为 `@loader_path/../../../Frameworks/LaunchServicesCompat.dylib`。[旧审计](../VirtualMac/scripts/audit-ipad-package-stage.sh#L289)也列出这条相对引用。[MobileDevice 的改写](../VirtualMac/scripts/build-ipad-installation.sh#L199)则指向 `@loader_path/../../../CoreServicesCompat.dylib`，该库位于 Installation.xpc 内，单独编入 `coreservices_compat.c`，没有框架重导出。两条链路分别校验。

本次在 repo 和两个固定参考树均未找到 `CoreServices.h`、`CoreServices.tbd` 或 `LaunchServicesCompat.dylib` 成品。[签名前约定](phase4-payload.md#launchservicescompat-与-coreservices)中的系统安装名是待核的预期值。后续分别取证。

1. **macos-26** 上记录实际 Xcode、iPhoneOS SDK 和链接器版本。检查 `System/Library/Frameworks/CoreServices.framework/` 下的桩、设备架构、安装名、导出和转发关系，同时复查五个普通链接框架和直接头。核对两套配置的实际链接参数、arm64e 链接诊断。取得真实新库后用 `otool -l` 区分自身安装名、普通加载和重导出，复核 VMM 的加载类型、导入记录、该库本地入口的实际导出及其余未定义符号。`dynamic_lookup` 或 `otool -L` 列出的名称本身不足以确认重导出。
2. **20C65 和真机**上核系统 CoreServices 的实际安装名、符号提供方和转发链，检查本地入口与系统导出的关系、调用约定及其余 VMM 导入能否解析。分别验证普通启动和恢复共用的 VMM 能否加载并运行。20D67 和 SDK 桩均不能代替此项。

### 功能资源

| 项目 | 已核来源、目标和缺口 |
| --- | --- |
| 图标 | [旧资源脚本](../VirtualMac/scripts/build-ipad-app.sh) 使用 `assets/VirtualMac.png`。其 SHA-256 与 deb 的 `AppIcon1024x1024.png` 相同。目标在应用根部，另需 `AppIcon60x60@2x.png`、`AppIcon60x60@3x.png`、`AppIcon76x76@2x.png`、`AppIcon83.5x83.5@2x.png`，分别实测 120、180、152、167 像素正方形。核对 `CFBundleIcons` 和 `CFBundleIcons~ipad`。工程有模板、启动画面、安装器图、壁纸、本地化和 `ipsws_v2.json`，未复制这组图标 |
| GuestTools | [build-guest-tools.sh](../VirtualMac/scripts/build-guest-tools.sh) 和 [VZGuestTools.m](../VirtualMac/vz/host/VZGuestTools.m) 要 `GuestTools/VirtualMacGuestTools.tar.gz`。deb 归档只有旧版客户机应用、OpenGLPVGCompat 和 LaunchAgent，缺 `Library/VirtualMac/Gamepad/{VirtualMacGamepadReceiver,Start VirtualMac Gamepad.command}`。当前 guest、OpenGL、手柄工具源码及资源存在，工程没有新版归档。以后用 `tar -tvzf` 查目录和可执行位，区分 macOS 客户机内容与 iOS 可执行文件 |
| 网络共享 | 22D68 的 `usr/libexec/{InternetSharing,bootpd}`、`usr/sbin/rtadvd`，以及源码产生的 AuthorizationCompat、NetworkMemoryPolicy、OpenDirectoryCompat 三库。见 [共享脚本](../VirtualMac/scripts/build-ipad-network-sharing.sh) 和 [辅助脚本](../VirtualMac/scripts/build-ipad-network-helpers.sh)。deb 原位置见表中 `network`，使用 `@loader_path/../lib` 和系统 `/usr/lib/libmrc.dylib`，还涉及 `vzi.apple.bootpd` 和旧 launchd 配置。独立版无对应目标目录、派生监督或权限映射。不得照搬系统级部署。NAT、桥接、DHCP、DNS、IPv6 均未验证 |
| 原生触控 | [VZNativeTouchIdentity.m](../VirtualMac/vz/host/VZNativeTouchIdentity.m) 的三项整文件哈希中，发布版 Virtualization、VMM 相符。PVG 实测 `58e26194ec924f3d66ca9110c7c31b35799258cefbdcb31b2b66595759652588`，期望 `3512e12ca89f29d1e3e27ced5df9483931475f2fa7451403a1d6dd6a73ddb61b`。保留默认关闭和既有校验，任何重新签名后都要重新核对 |

## 5. 本轮复验

在 `repo` 执行以下现有检查，全部通过。`-B` 仅禁止写 Python 字节码缓存。

```powershell
python -B -X utf8 VirtualMac/scripts/restore-deps.py --check --henge ../ref/Henge
python -B -X utf8 VirtualMac/scripts/generate-xcode-project.py --check
python -B -X utf8 VirtualMac/scripts/validate-standalone.py
python -B -X utf8 VirtualMac/scripts/validate-localizations.py
```

结果为 58 个锁定文件、26 个 C 源、455 个工程对象、8 个目标、116 个源码或头路径、34 个复制位置、9 项基础权限、2 项 XPC 配置、14 组内存边界、37 套语言及 314 条文案。另以 Git Bash 对 34 份脚本按 LF 输入做 `bash -n`，比对 7 个框架 UUID、3 个固件哈希、2 个 XPC 相对路径。错误 deb、错误 DMG、循环链接三个反例均被拒绝。既有检查通过只覆盖源码和工程声明，不表示已生成可运行的 App。
