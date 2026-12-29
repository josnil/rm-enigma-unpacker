# RM Enigma Unpacker（一种 RM 常见加密解密工具）

针对 **Enigma Virtual Box（EVB）** 打包的 RPG Maker（NW.js / MV / MZ）游戏的通用虚拟文件系统解包器。

纯 Python 3 标准库实现，**零第三方依赖**，无需 `pip install`，单文件即可运行。

---

## 它解决什么问题

不少 RPG Maker 游戏的发行版会把整个 `www/` 目录用 Enigma Virtual Box 塞进主程序 `.exe` 的 `.enigma1` 节中，运行时由 `.enigma2` 加载器在内存里虚拟挂载。因此磁盘上往往看不到 `www/`，或者只有一个空目录，无法直接查看、备份或研究其中的 `index.html` / `js/` / `audio/` / `img/` 等资源。

本工具直接解析 EVB 的虚拟文件系统表（TOC），把内嵌文件原样还原到磁盘，支持**未压缩存储**与 **aPLib 压缩**两种条目，并兼容新旧两代 TOC 布局。

> 说明：这里处理的是「打包/封装层」，并非 RPG Maker 的 `Data/*.json` 加密或 `*.rpgsave` 存档加密，详见「支持范围与限制」。

---

## 快速开始

环境要求：**Python 3.8+**（Windows / Linux / macOS 均可）。

```bash
# 1. 查看目标是否为 EVB 打包，并定位文件系统签名
python rm_enigma_unpack.py --info MyGame.exe

# 2. 只列出内嵌文件清单（不写盘）
python rm_enigma_unpack.py -l MyGame.exe

# 3. 解出全部内嵌文件（通常就是游戏的 www/ 内容）
python rm_enigma_unpack.py MyGame.exe ./www

# 4. 老版本 Enigma（6.x / 7.8x）若默认模式失败，加 --legacy
python rm_enigma_unpack.py --legacy OldGame.exe ./www

# 5. 校验内置 aPLib 解码器
python rm_enigma_unpack.py --self-test
```

### 命令行参数

| 参数 | 说明 |
| --- | --- |
| `file` | EVB 打包的 `.exe`，或独立的 `.evb` 外部封包 |
| `output` | 输出目录，默认当前目录 `.` |
| `-l`, `--list` | 仅打印 TOC 清单，不提取文件 |
| `--legacy` | 强制使用旧版（6.x / 7.8x）TOC 布局；默认自动尝试 modern 并在失败时回退 |
| `--offset N` | 从文件字节偏移 `N` 开始搜索 `EVB\0` 签名（用于多签名/overlay 场景） |
| `--info` | 打印检测信息（PE `.enigma1` 节是否存在、EVB 签名偏移、文件大小）后退出 |
| `--self-test` | 运行内置 aPLib 解码器自测向量后退出 |
| `-q`, `--quiet` | 静默模式（`-l` 时仍输出清单） |

---

## 工作原理

1. **识别**：EVB 打包的 PE 通常带有 `.enigma1`（虚拟文件系统 + 原始 PE 头信息）与 `.enigma2`（压缩的加载器 DLL）两个节；虚拟文件系统的 TOC 起始于 `EVB\0`（`45 56 42 00`）签名。
2. **TOC 解析**：按固定结构顺序读取 `MAIN` / `FOLDER` / `FILE` 节点（UTF-16LE 文件名），得到每个文件的 `original_size`、`stored_size` 与数据偏移。
   - **modern（9.7x / 10.7x / 11.x）**：文件表与文件数据分为两个区域，数据偏移由 `main_node.size` 推导。
   - **legacy（6.x / 7.8x）**：每个文件节点后立即跟随自身数据，使用旧版可选文件结构（49 字节）。
3. **内容还原**：`original_size == stored_size` 时直接拷贝；否则读取 chunk 表（每 12 字节一组：`chunk_size / total_size / padding`，末项可能仅 4 字节），逐块用内置纯 Python **aPLib** 解码器解压。
4. **安全**：校验节点名不含路径分隔符或 `..`，防止路径穿越；解压时按 `original_size` 限制输出长度。

### 实测案例

以 RPG Maker MV / NW.js 游戏《大千世界》`TheWorld.exe`（342,092,288 字节，`.enigma1` 位于 `0x187A00`，`EVB\0` 位于 `0x187AD2`）为例：

- 解出 `www/`：**3490 个文件 / 339,698,937 字节（约 323.96 MiB）**
- 包含 `index.html`、`package.json`、`js/rpg_core.js`、`js/plugins.js`、`js/plugins_cn/`、`audio/`、`img/`、`fonts/`、`glsl/`、`icon/` 等
- 与 `evbunpack.exe` v0.2.6 的解包结果做**逐文件 SHA-256 全量对照：3490/3490 完全一致，0 差异**
- `python rm_enigma_unpack.py --self-test` 通过 aPLib 官方自测向量

---

## 支持范围与限制

| 项目 | 状态 |
| --- | --- |
| EVB 9.7x / 10.7x / 11.x（modern TOC） | ✅ 支持 |
| EVB 6.x / 7.8x（legacy TOC，`--legacy`） | ✅ 支持 |
| 原始存储条目 | ✅ 支持 |
| aPLib 压缩条目 | ✅ 支持（内置解码器） |
| 独立 `.evb` 外部封包 | ✅ 支持（`--offset 0`） |
| 还原宿主 PE 可执行文件 | ❌ 不支持（仅提取虚拟文件系统） |
| RPG Maker `Data/*.json` / 插件自有加密 / `*.rpgsave` 存档解密 | ❌ 不支持（属于另一层游戏自有加密） |
| EVB 注册表虚拟化 | ❌ 不支持 |

---

## 常见问题

- **提示 `EVB\0 signature not found`**：目标不是 Enigma Virtual Box 打包，或使用了自定义/混淆的节名与签名。可先用 `--info` 检查。
- **modern 与 legacy 都失败**：尝试 `--offset` 指定其它签名位置，或确认文件未损坏。
- **解出的 `data/` 目录里没有 `System.json`**：部分游戏把数据另行加密或放在插件/服务端，不在 EVB 虚拟文件系统内；本工具只负责把 exe 里封装的原始文件还原。

---

## 免责声明（请务必阅读）

1. **用途限制**：本工具仅用于**学习研究、文件格式分析、对本人合法拥有的文件进行数据备份/还原，以及经授权的安全与兼容性测试**。
2. **禁止用途**：使用者不得将本工具用于破解付费软件、绕过授权或 DRM、盗版分发、侵害他人著作权或商业秘密、窃取/篡改他人数据，或任何违反所在地区法律法规及平台服务条款的行为。
3. **权利归属**：Enigma Virtual Box、RPG Maker、aPLib 等名称、格式与相关商标/版权归其各自权利人所有。本项目不包含上述商业软件的任何代码，仅实现对公开容器格式的解析；如权利方认为本项目内容不妥，请联系仓库所有者，将及时删除或调整。
4. **无担保**：本工具按「原样（AS IS）」提供，不附带任何明示或默示担保（包括但不限于适销性、特定用途适用性与不侵权保证）。因使用或无法使用本工具导致的任何数据损坏、损失或法律责任，均由使用者自行承担，作者与贡献者不承担任何责任。
5. **合规责任**：使用者有义务自行确认其对目标文件拥有合法权限，并自行承担使用后果。

---

## 许可与致谢

- 本项目采用 **Apache License 2.0** 发布，详见 [LICENSE](LICENSE)。
- Enigma Virtual Box TOC 布局参考了 [evbunpack](https://github.com/mos9527/evbunpack)（mos9527，Apache-2.0）。
- aPLib 解码算法参考了 [aplib](https://github.com/snemes/aplib)（Sandor Nemes）及 Magnus Persson 的原始 aPLib 1.1.1 实现。
- 归属声明详见 [NOTICE](NOTICE)。
