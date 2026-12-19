# 从打包位置定位到源码

`errormaps` 只为已通过管理员鉴权的异常详情生成源码坐标。解析器只读私有目录，不发送事件，不读取源文件，不连接网络，不写数据库。

## 详情接口

进程内复用一个 `errormaps.New(root)`。服务端配置项 `DESKTOP_ERROR_MAPS_DIR` 指向私有根目录的绝对路径。留空即关闭。目录和所有父目录都不能经过符号链接，服务账号只需要读权限。目录应在工作区、网站静态目录、下载目录和安装包之外。

从数据库取完详情、释放读事务后，按事件和帧的原顺序组装整页 `[]errormaps.Frame`，调用一次 `locations := resolver.Resolve(ctx, frames)`。每帧使用该事件自己的 `Brand`、`Version`、`BuildID`、`Process`、`WebclientBuildID` 和打包帧的 `File`、`Line`、`Column`。可选的 WebClient 编号缺失时传空字符串。禁止在接收、入库、列表、统计和状态更新时调用。

返回结果按输入顺序排列。保留原打包帧，在**详情响应专用**的帧结构中匿名嵌入 `errormaps.Location`。成功时仅增加 `sourceFile`、`sourceLine`、`sourceColumn`，例如 `src/main/index.ts` 第 3 行第 9 列。行列从 1 开始，列按 JavaScript 的 UTF-16 代码单元计算。取同一行当前区间的起始源码坐标，不按字符数推算偏移。遇到明确无映射的区间就停止沿用之前的坐标。

`location.OK() == false` 表示未定位。空结果序列化为 `{}`，页面显示原位置和“未还原”。遇到未知编号、错版、校验失败、第三方代码、非法路径、文件缺失、非普通文件、损坏映射、越界或预算不足时均如此处理。超过 400 帧会返回 nil，调用方若发现长度不符，直接返回原详情。

## 私有目录

```text
<root>/
  desktop/<buildId>/
    manifest.json
    dist-electron/main/index.js.map
    dist-electron/preload/index.js.map
    dist-renderer/assets/index-1234abcd.js.map
  webclient/<webclientBuildId>/
    build.json
    manifest.json
    js/main.1234abcd.js.map
    js/10056.0be8ee7d.chunk.js.map
```

- Desktop 使用 `zenmind-desktop/scripts/lib/release-maps.mjs` 生成的整个编号目录。文件名用正斜杠。`main/`、`preload/` 补 `dist-electron/`，`assets/` 补 `dist-renderer/`。校验事件品牌、版本、构建编号和清单内的提交、脚本摘要，按清单精确匹配文件。缺少 `mapSha256` 的第三方脚本不定位。
- 内嵌前端只使用 `process=webclient` 的独立 `webclientBuildId` 和 `js/` 文件。版本与提交使用同次编译的 `build.json`，不借用 Desktop 的版本，也不回退到 Desktop 映射。仅接受 `webpack://agent-webclient/./src/...` 或省略 `./` 的同项目源码名。
- 两端均校验清单的 `scriptsSha256`、映射原始字节的 `mapSha256`、映射内部 `file`、`x_buildId` 和 `x_lineLengths`。清单摘要绑定构建编号、提交、品牌、版本和排序后的脚本名与 SHA-256。脚本字节在构建端校验，服务端不需要 JS 副本。摘要不能证明匿名上报者身份，也不能识别整套私有文件被人重新生成。因此只接收可信构建归档，按编号只读保存。
- 每次详情最多处理 32 个不同的构建与文件组合，总读取上限 64 MiB，每个清单或构建信息上限 1 MiB，单个映射上限 24 MiB、400 万个区间。每个文件只扫描一次，只保存请求中需要的坐标。单解析器最多并发处理两页，忙时直接返回未定位。请求取消后停止后续解析。使用 Linux 或 macOS 本地文件系统，避免慢速网络挂载。

## 归档发布

从同一次正式构建取最终文件名和脚本摘要。只发布完整、不可覆盖的编号目录，先在私有暂存目录校验，再原子移入对应产品目录。保留受支持的全部构建，最后一次可能采集后至少再覆盖客户端 24 小时队列及服务端 30 天留存期。独立 WebClient 升级时保留旧编号。即使桌面编号为 `unknown`，WebClient 仍按自身编号定位。

清单 `manifest.json` 包含 `schemaVersion: 1`、`buildId`、`brand`、`version`、`commit`、`scriptsSha256` 和 `files`。每项含 `file`、`sha256` 和可选的 `mapSha256`。脚本摘要是 `JSON.stringify([buildId, commit, brand, version, files.map(f => [f.file, f.sha256]).sort()])` 的 UTF-8 字节的 SHA-256，所有摘要以小写十六进制表示。WebClient 的品牌固定为 `webclient`，另需 `buildSha256` 绑定 `build.json` 的原始字节。该文件含 `id`、`version`、`commit` 和 RFC 3339 时间 `builtAt`。

映射使用 Source Map v3，仅含 `version`、`file`、`sources`、`names`、`mappings`、`x_buildId` 与 `x_lineLengths`。每行长度按最终 JS 的 UTF-16 代码单元计算，不含换行符。禁止原始源码和本机路径。示例和损坏归档用例见 [resolver_test.go](resolver_test.go)。

## 包测试

在服务端项目根目录使用本地 Go 1.26 运行 `go test -mod=readonly -count=1 -race ./internal/errormaps`。测试通过 `t.TempDir()` 创建并清理私有样例。将 `TMPDIR`、`GOTMPDIR`、`GOCACHE` 指向独立临时目录，并设置 `GOPROXY=off` 可隔离输出并禁止依赖下载。
