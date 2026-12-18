# Lanvia（岚渡） · 交互与视觉方案

评审日期为 2026-12-18。双击 [index.html](index.html) 在本机浏览器操作。示例均为虚构数据，页面没有账户输入、接口请求、远程资源、跟踪或持久化。浏览器标题上方一行是原型工具，提供外观、故障与菜单栏入口，桌面产品不重复显示这行。

## 调研及取舍

设计调研依据公开文档和项目说明。原型只使用虚构数据。每行链接指向对应的一手资料。

|资料|可取之处|在 Lanvia 中的选择|
|---|---|---|
|[Surge for Mac 更新记录](https://nssurge.com/support/mac/release-notes/) · [增强模式](https://manual.nssurge.com/features/enhanced-mode.html)|按策略查找请求，停止隐藏窗口的重绘，接管异常有明确入口|连接详情同时给命中规则和实际出口。接管异常保留原因与恢复入口，窗口隐藏时停止图表刷新|
|[Clash Verge Rev 模式说明](https://www.clashverge.dev/guide/term.html) · [入门](https://www.clashverge.dev/guide/quickstart.html)|区分应用流量进入方式和出站策略，先导入再选择|系统代理、TUN 独立开关，规则/全局/直连共用一个选择器，企业访问另有更高优先级|
|[Clash Party 项目说明](https://github.com/mihomo-party-org/clash-party)|本地修改、覆写及备份恢复|用户规则优先，远程更新保留本地改动。仅数据导入，预览跳过项，明确恢复范围，不运行订阅脚本|
|[FlClash 桌面能力](https://github.com/concord-net/FlClash) · [变更记录](https://github.com/concord-net/FlClash/blob/main/CHANGELOG.md)|链接和文件并列导入、兼容提示、托盘和全局快捷键|文件与订阅共用预览，验证状态不依赖主窗存在。禁止网址直接导入或触发连接|
|[Stash 策略组](https://stash.wiki/proxy-protocols/proxy-groups)|手选、延迟优选和顺序故障转移含义清晰|在同一行展示策略和落地节点，测速明确触发，不自动识别工作地点|
|[Proxyman 快速上手](https://proxyman.com/posts/2019-06-14-getting-started-with-proxyman) · [组合筛选](https://proxyman.com/docs/advanced-features/multiple-filters)|从应用或域名快速缩小排查范围|连接表内搜索并按出口筛选，检查器说明去向，不解密业务 HTTPS 或展示载荷|
|[Little Snitch Network Monitor](https://help.obdev.at/littlesnitch7/monitor-overview)|搜索、分组、时段及检查器分工明确|活动连接与历史聚合分离，历史可限期或关闭，默认不给目的域名建长期档案|
|[Apple HIG 侧边栏](https://developer.apple.com/design/human-interface-guidelines/sidebars) · [菜单栏](https://developer.apple.com/design/human-interface-guidelines/the-menu-bar) · [NSStatusItem.menu](https://developer.apple.com/documentation/appkit/nsstatusitem/menu)|侧边栏承载稳定导航，系统菜单提供常用操作|图标由系统展开下拉菜单，原生勾选和子菜单切换状态。认证使用单独窗口，关闭主窗口不会丢失挑战|

## 信息架构与任务

- **总览**回答三个问题。谁正在接管、哪个目标走哪条路、断开 VPN 后什么还能用。
- **代理与策略、订阅、企业 VPN、分流规则**负责配置。内网范围始终独立。网关资源单列，本地规则排序与订阅更新互不覆盖。
- **网络连接、流量统计、日志诊断**负责排查。点一条连接查看决策，切换时段与维度核对本机统计，诊断先给本地结果，联网验证另行触发。
- **设置**承载外观、快捷键、通知、启动和数据保留。退出与关窗分离。菜单栏用相同状态做短路径切换。
- 首页和菜单栏只显示系统代理与 TUN 两个开关。在外需要公司网络时手动连接 VPN，按网关要求在独立窗口输入口令。连接后公司目标优先走 VPN，未连接、取消、掉线或过期时照常按本地与订阅规则分流，既可直连也可经订阅节点。规则、全局、直连收进「代理与策略」。
- 切换公共出口时先看当前策略，再搜索、收藏、选节点或按需测速。更新订阅要能看到上次成功与失败后保留的版本。套餐流量和本机收发分别标明来源。
- 菜单栏可以直接登录和验证。原型仅允许填入演示值。正式客户端由网关决定是否挑战，表单使用原生安全输入框。

## 两种布局的取舍

```text
方案一（采用）                             方案二（未采用）
┌────┬─────────────────────────┐        ┌──────────────────────────┐
│导航 │ 总览   系统代理    TUN │        │ 顶部横排全部页面        │
│    │ 国外网站      订阅节点   │        ├────────┬────────┬────────┤
│    │ 示例地址  去向    策略   │        │ 节点   │ VPN    │ 套餐   │
│    │ 示例地址  去向    策略   │        ├────────┴────────┴────────┤
│    │ 速率趋势    │ 套餐及用量 │        │ 单独图表及更多状态…   │
└────┴─────────────┴───────────┘        └──────────────────────────┘
```

评审时撤下同权重的独立数字卡。它们难以直接说明断线后公司域名的去向。改用按目标对齐的四条路径，从左到右显示示例目标、预计去向、策略依据与操作。标出需要 IP 的结果，实际连接另设入口。其他页面使用紧凑表格或检查器。内容左对齐、流量与延迟右对齐。

## 视觉规范

- 主窗口默认 1152 × 754 pt，紧凑下限 912 × 614 pt。同一比例下外观切换保持窗口尺寸。浅色为纸白 `#FFFFFF`、侧栏 `#F1F4F7`、正文 `#172232`、强调蓝 `#005AC5` 与青 `#006C62`。深色背景 `#1C2026`、正文 `#EAF0F6`。状态配有文字和符号。按 [WCAG 对比度说明](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html) 检查自定义前景和背景，系统绘制的控件单独观察。
- 参照 [Apple 排版](https://developer.apple.com/design/human-interface-guidelines/typography) 和 [Material 文字层级](https://m3.material.io/styles/typography/applying-type) 划分用途。拉丁文字及等宽数字用内置 [Google Sans](https://github.com/google/fonts/tree/d4eb04601981780781306966afb88e876652bab4/ofl/googlesans)，中文使用对应字重的苹方。默认正文 13 pt、辅助信息与认证输入 12 pt、表格次级标记 11 pt、分组标题 14 pt、表单标题 17 pt、页面标题 19 pt、速率 20 pt。标题和系统控件保留原生行为。窗口菜单支持 80%、90%、100%、110%、125%、150% 六档，超出当前屏幕的档位不可用。
- 依据 [Apple 表单](https://developer.apple.com/design/human-interface-guidelines/sheets)、[文本输入](https://developer.apple.com/design/human-interface-guidelines/text-fields) 和 [模态交互](https://developer.apple.com/design/human-interface-guidelines/modality) 拆分普通编辑与独立认证。编辑表宽 512 pt，高度随内容变化，过高时内部滚动。账号密码与手动口令共用一扇独立窗口，等宽标签常驻，输入框高 27 pt。占位与输入同为常规字重左对齐，错误、进度与倒计时就地更新。可在[原生窗口对照](../docs/gallery/index.html#otp-input)中核对。
- 预计的订阅节点用蓝色表示，企业 VPN 用青色。上下行用蓝、青两线，图中带时间、单位和来源。常规按钮使用原生外观，破坏操作须就近确认。键盘可聚焦，Esc 返回，回车提交，搜索有清除入口，支持减少动态效果。
- 直接使用资源目录的 B 原版等比位图、20 张菜单栏模板及对应的 2× 位图。界面内线性功能图标仅为本原型自绘的通用控件示意，落地使用系统符号。未重新绘制品牌图标。

## 评审边界

这是方向稿，演示数据不反映实机网络、套餐、权限或真实登录。切换演示故障可查看处理方式。原生菜单的定位、键盘交互和外观由 macOS 管理，窗口缩放不改变系统菜单。
