# NoMoreWalls

> ### 📌 自用版说明
>
> 本仓库是 [peasoft/NoMoreWalls](https://github.com/peasoft/NoMoreWalls) 的**个人自用版**，节点数据与上游同源，仅按个人使用习惯做了些小调整（如地区组改为 `url-test` 自动测速、新增 `🤖 AI` 分组等），方便自己开箱即用。
>
> 🙏 衷心感谢上游作者 **peasoft** 的无私付出与长期维护——正是这份坚持，才让大家每天都有新鲜可用的节点；也欢迎顺手去上游仓库点个 ⭐，支持原作者。
>
> 如果你想要原汁原味的上游版本，请移步 👉 [peasoft/NoMoreWalls](https://github.com/peasoft/NoMoreWalls)。

[![Fetch Status](https://github.com/unclelu/nmw/actions/workflows/fetch.yml/badge.svg)](https://github.com/unclelu/nmw/actions/workflows/fetch.yml) [![Stars](https://img.shields.io/github/stars/unclelu/nmw?style=flat)](https://www.star-history.com/?repos=unclelu%2Fnmw) [![Forks](https://img.shields.io/github/forks/unclelu/nmw?style=flat)](https://github.com/unclelu/nmw/forks) [![Repo size](https://img.shields.io/github/repo-size/unclelu/nmw)](https://github.com/unclelu/nmw/commits) [![jsDelivr stats](https://data.jsdelivr.com/v1/package/gh/unclelu/nmw/badge?style=rounded)](https://www.jsdelivr.com/package/gh/unclelu/nmw) ![Vistors](https://visitor-badge.laobi.icu/badge?page_id=unclelu.nmw) [![996.icu](https://img.shields.io/badge/link-996.icu-red.svg)](https://996.icu) [![LICENSE](https://img.shields.io/badge/license-Anti%20996-blue.svg)](https://github.com/unclelu/nmw/blob/master/LICENSE.md)

自动抓取合并互联网上的公开节点。

## 公告

**我们拒绝为任何“女权组织”提供任何服务！我们绝不允许任何企图破坏中国国家和社会稳定的组织或个人使用本服务！**

本项目拒绝为**流氓资本家**提供任何服务！特别的，项目的许可证**严格禁止**实行 996 工作制的公司使用本项目！

此项目包含“反 996 许可证”，请各位使用者**不要违法违规要求别人加班，自觉遵守《中华人民共和国劳动法》及其它法律法规**！

**本项目提供的 Clash 订阅包含我们精心设计的分流规则，Google Play 软件秒下 (限国行机)，自动识别被墙域名，只需将 `🐟 漏网之鱼` 维持在 `DIRECT` 即可！**

由于 [BootCDN/Staticfile 已被病毒公司收购](https://www.52pojie.cn/thread-1944970-1-1.html)，我们拦截了这些网站。

如果您访问部分网站时遇到问题，可以将 `🚨 病毒网站` 分类切换为 `DIRECT`，但是您需要**自行承担一切安全风险，包括但不限于广告骚扰，账号被盗，设备中毒**等，请三思而后行！！！

为防止失联，我们建立了镜像：<https://peasoft.github.io/NWalls.html>

另有**理论上永不被墙的** jsDelivr 镜像，**强烈建议**收藏：<https://www.jsdelivr.com/package/gh/unclelu/nmw>

我们新增了 [`snippets` 目录](./snippets/) 来存放从 `list.meta.yml` 中拆分出的配置片段，用于将本项目提供的一些配置整合到你自己的配置中。此目录中还有本项目的独立规则集覆写文件。

免费节点的安全无法保障，不建议通过节点访问明文网站，也 [不要用免费节点挖矿](https://www.youtube.com/watch?v=5Uq8uNVy0DE)！（挖矿协议是明文的，恶意节点可以修改目标钱包）

### 为什么 *不要* 使用付费节点？

1. 付费节点存在付完费厂商立即跑路的**诈骗风险**，且一旦被骗钱款**无法追回**！
2. 付费节点需要注册账号并付费，厂商可以借此收集你的**个人信息**然后倒卖！付费节点管理程序可能**存在漏洞**，由 ZF 支持的黑客也可能把你的个人信息提交给 ZF。

推荐阅读 [DiningFactory/panda-vpn-pro](https://github.com/DiningFactory/panda-vpn-pro)。

## 使用方法

注意：下列 JsDelivr 链接有长时间缓存，得到的订阅可能存在 1 小时 ～ 7 天 不等的延迟。更新订阅时优先使用非 JsDelivr 订阅；如无法更新再使用 JsDelivr 订阅，然后在开启代理的情况下从“原始链接”更新。

添加 Base64 订阅：
- [原始链接](https://raw.githubusercontent.com/unclelu/nmw/master/list.txt)
- [GhProxy.org](https://gh-proxy.org/https://raw.githubusercontent.com/unclelu/nmw/master/list.txt)
- 此处不公开部分私有镜像站
- [JsDelivr 默认 (当前 Fastly)](https://cdn.jsdelivr.net/gh/unclelu/nmw@master/list.txt)
- [JsDelivr Fastly CDN](https://fastly.jsdelivr.net/gh/unclelu/nmw@master/list.txt)
- [JsDelivr Cloudflare CDN](https://testingcf.jsdelivr.net/gh/unclelu/nmw@master/list.txt)
- [JsDelivr GCore CDN](https://gcore.jsdelivr.net/gh/unclelu/nmw@master/list.txt)

或添加**本地实测版** Base64 订阅：
- [原始链接](https://raw.githubusercontent.com/unclelu/nmw/master/list.verified.txt)
- [GhProxy.org](https://gh-proxy.org/https://raw.githubusercontent.com/unclelu/nmw/master/list.verified.txt)
- [JsDelivr 默认 (当前 Fastly)](https://cdn.jsdelivr.net/gh/unclelu/nmw@master/list.verified.txt)
- [JsDelivr Fastly CDN](https://fastly.jsdelivr.net/gh/unclelu/nmw@master/list.verified.txt)
- [JsDelivr Cloudflare CDN](https://testingcf.jsdelivr.net/gh/unclelu/nmw@master/list.verified.txt)
- [JsDelivr GCore CDN](https://gcore.jsdelivr.net/gh/unclelu/nmw@master/list.verified.txt)

或添加 Clash Meta 订阅：（如果使用的是原版 Clash，请将链接最后的 `.meta.yml` 替换成 `.yml`。我们始终建议您使用 Clash Meta 而不是已被废弃的 Clash。**提醒：Clash Meta (mihomo) 是有手机版的！还在用 Clash For Android 的用户请尽快迁移至 [Clash Meta For Android](https://github.com/MetaCubeX/ClashMetaForAndroid)！**）
- [原始链接](https://raw.githubusercontent.com/unclelu/nmw/master/list.meta.yml)
- [GhProxy.org](https://gh-proxy.org/https://raw.githubusercontent.com/unclelu/nmw/master/list.meta.yml)
- 此处不公开部分私有镜像站
- [JsDelivr 默认 (当前 Fastly)](https://cdn.jsdelivr.net/gh/unclelu/nmw@master/list.meta.yml)
- [JsDelivr Fastly CDN](https://fastly.jsdelivr.net/gh/unclelu/nmw@master/list.meta.yml)
- [JsDelivr Cloudflare CDN](https://testingcf.jsdelivr.net/gh/unclelu/nmw@master/list.meta.yml)
- [JsDelivr GCore CDN](https://gcore.jsdelivr.net/gh/unclelu/nmw@master/list.meta.yml)

或添加**本地实测版** Clash Meta 订阅（按真实出口归属重命名与分组，节点数不足 3 的冷门国家合并为 🌐 其他地区组；文件由本地命令 `python -m nomorewalls probe` 探测生成并推送，归属与存活为探测时刻快照；原版 Clash 请将 `.meta.yml` 替换为 `.yml`）：
- [原始链接](https://raw.githubusercontent.com/unclelu/nmw/master/list.verified.meta.yml)
- [GhProxy.org](https://gh-proxy.org/https://raw.githubusercontent.com/unclelu/nmw/master/list.verified.meta.yml)
- [JsDelivr 默认 (当前 Fastly)](https://cdn.jsdelivr.net/gh/unclelu/nmw@master/list.verified.meta.yml)
- [JsDelivr Fastly CDN](https://fastly.jsdelivr.net/gh/unclelu/nmw@master/list.verified.meta.yml)
- [JsDelivr Cloudflare CDN](https://testingcf.jsdelivr.net/gh/unclelu/nmw@master/list.verified.meta.yml)
- [JsDelivr GCore CDN](https://gcore.jsdelivr.net/gh/unclelu/nmw@master/list.verified.meta.yml)

或添加自更新的 Clash Meta 订阅：（适用于不支持自动更新订阅的客户端，或是直接使用内核。尽管该文件很少变更，我们仍然建议您定期手动更新本地配置。更多详情请见 [配置片段说明](./snippets/README.md)）

- [原始链接](https://raw.githubusercontent.com/unclelu/nmw/master/snippets/example.yml)
- [GhProxy.org](https://gh-proxy.org/https://raw.githubusercontent.com/unclelu/nmw/master/snippets/example.yml)
- 此处不公开部分私有镜像站
- [JsDelivr 默认 (当前 Fastly)](https://cdn.jsdelivr.net/gh/unclelu/nmw@master/snippets/example.yml)
- [JsDelivr Fastly CDN](https://fastly.jsdelivr.net/gh/unclelu/nmw@master/snippets/example.yml)
- [JsDelivr Cloudflare CDN](https://testingcf.jsdelivr.net/gh/unclelu/nmw@master/snippets/example.yml)
- [JsDelivr GCore CDN](https://gcore.jsdelivr.net/gh/unclelu/nmw@master/snippets/example.yml)

或添加 Sing-Box 订阅：（第三方提供转换，不支持本项目的节点选择和分流规则。建议在本地搭建转换服务。）
- [转换链接（第三方）](https://subwork.top/singbox?config=https%3A%2F%2Fraw.githubusercontent.com%2Funclelu%2Fnmw%2Fmaster%2Fsnippets%2Fnodes.meta.yml&ua=&selectedRules=%5B%22Location%3ACN%22%2C%22Private%22%2C%22Non-China%22%2C%22Github%22%2C%22Google%22%2C%22Youtube%22%2C%22AI+Services%22%2C%22Telegram%22%5D&customRules=%5B%5D&enable_clash_ui=true)

## 免责声明

订阅节点仅作学习交流使用，用于查找资料，学习知识，不做任何违法行为。所有资源均来自互联网，仅供大家交流学习使用，出现违法问题概不负责。**做出违法行为需要承担法律责任，侥幸逃脱是不可能的**！~~为阻止违法行为，本项目随时可以停止运行~~ 本项目可以采取各种技术手段来尽力阻止违法行为。

## 关于 Fork 和在线部署

不是说不能 Fork，但是请记得定时点击仓库中的 Sync fork 来同步更新仓库内容。这个项目是有时效性的，老版本基本都不能用了。

## 本地部署

请确保你安装了 Python 且版本大于等于 3.10。

1. 使用 Git 克隆本仓库，由于本仓库的完整 Commit 历史极大，请务必指定 `--depth=1`：
    ```bash
    git clone https://github.com/unclelu/nmw.git --depth=1
    ```
    或者 [下载项目文件](https://github.com/unclelu/nmw/archive/refs/heads/master.zip) 并解压。
2. 安装依赖库
    ```bash
    pip install -r requirements.txt
    pip install --no-deps -e .
    ```
3. 如果你所在地区没有墙或你在使用 Tun 模式或透明代理：创建空白文件 `local_proxy.conf`，填入 `NONE`，然后跳到第 9 步
4. 如果你已有代理，请跳到第 8 步
5. 创建空白文件 `local_proxy.conf`
6. 运行 `python -m nomorewalls fetch`
7. 将生成的订阅导入代理工具并正确配置好代理
8. 在 `local_proxy.conf` 中按如下格式填入你的代理工具的 http(s) 地址，如：
    ```plain
    http://127.0.0.1:7890/
    ```
9. 如有需要，可将 `fetch_config.yml` 复制为 `local_fetch_config.yml` 并调整相关设置
10. 运行 `python -m nomorewalls fetch`
11. 你已获得完整订阅

> **本地实测版（已实现）**：按真实出口归属（拨测实测 > 服务器归属兜底）重命名节点的派生订阅，实现为本地命令 `python -m nomorewalls probe`。实测版文件为 `list.verified.txt` / `list.verified.yml` / `list.verified.meta.yml`，由该命令探测后生成并推送，与上方按节点名标注分组的原始版并存、互不覆盖。

如果本地仓库长期未更新，也请使用 `--depth=1` 更新仓库：

```bash
git pull --depth=1
git reset --hard origin/master
```

## 一些题外话

- **[违法电影《监狱来的妈妈》，这些人是想对中国社会进行大规模脱敏训练](https://www.bilibili.com/video/BV1XcLD6BE6p/)**
- **什么才是真正的性别平等？（原视频已失效）我们要真正的平权而不是所谓的“女权”！“公平”不应成为特权的借口！**
- **[NGO 的影子借“公益”之名渗透名校！](https://www.bilibili.com/video/BV15JtnzMExo/)防范身边的境外势力渗透！**
- **[油罐车事件是最好的照妖镜，上赶着带节奏都是谁请大家记下来。](https://www.bilibili.com/video/BV1p1421b7Ki)私有化愈发严重影响的是所有中国人的切身利益，必须用公有平衡私有我们才有发展的前途。**

**上方事件的严重性已经远超下面的事情了！！！**

- **[百度？百毒！](https://user.guancha.cn/main/content?id=100552)魏则西去世3周年：害死他的百度广告和莆田系医院**
- **[没收违法所得的合法性与合理性基础欠缺——简评承德程序员事件](https://www.dehenglaw.com/CN/tansuocontent/0008/029562/7.aspx?MID=0902)**
- **[【BootCDN/Staticfile投毒分析】供应链投毒后，我们的选择还剩下哪些？](https://www.52pojie.cn/thread-1944970-1-1.html)**
- 未完待续……
<!-- - **[【独家恢复】我们的教育弄虚作假，到底是为了什么](https://peasoft.github.io/2023/08/26/cnedu.html)：如此视频，为何惨遭删除？我们恢复了这段视频，只为让更多人可以看清现实。** -->
<!-- - **[最流氓的软件可以流氓到什么程度？](https://www.zhihu.com/question/29129310)我翻开其他网页一查，歪歪斜斜的每页上都写着“危险网页”几个字。我横竖睡不着，仔细看了半夜，才从字缝里看出字来，满本都写着两个字是“霸权”！** -->
<!-- - **[《满江红》的行为艺术](https://www.bilibili.com/video/BV11v4y1t7Gw/)：秦桧竟是我自己？** -->
<!-- - **[「 深蓝洞察 」2022 年度最“不可赦”漏洞](https://mp.weixin.qq.com/s/P_EYQxOEupqdU0BJMRqWsw)：知名互联网厂商(TMD并夕夕)持续挖掘新的安卓 OEM 相关漏洞，在其公开发布的 App 中实现对目前市场主流手机系统的漏洞攻击**（[具体分析](https://mp.weixin.qq.com/s/kiLvnJSDZpYRHI_XiUx9gg)）~~现已被工信部提名~~ -->
<!-- - **[暑假学校敢补课？举报！](https://www.bilibili.com/video/BV1Vk4y1K79B)** -->
<!-- - **[一学校扔掉学生百余份外卖](https://www.bilibili.com/video/BV1a14y1S7n6)：涉嫌违法！** -->

## Star History

<a href="https://www.star-history.com/?repos=unclelu%2Fnmw">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=unclelu/nmw&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=unclelu/nmw&type=date&legend=top-left" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=unclelu/nmw&type=date&legend=top-left" />
 </picture>
</a>
