# PHI 泄露路径拓扑分析系统

PHI Leak Path Analyzer — 对 PHI（受保护健康信息）从数据库到外部的传播路径进行建模、分析和告警。

## 项目背景

在医院信息系统中，PHI 数据（患者姓名、诊断、医保信息等）通过多种渠道传播：数据库查询、文件共享、API 调用、邮件发送等。本工具将 PHI 数据传播路径建模为有向图，枚举所有从内部数据库到外部导出点的路径，帮助信息科和安保处发现高风险节点和脱敏盲点。

## 核心功能

- **路径拓扑建模**：将医院信息系统的数据节点和传播边建模为有向图
- **全路径枚举**：BFS/DFS 算法枚举所有从内部数据库到外部的传播路径
- **风险评估引擎**：基于脱敏规则和访问控制配置评估每条路径的风险等级
- **CLI 彩色报告**：命令行输出高风险路径清单，支持排序和筛选
- **HTML 可视化报告**：生成可打印的路径图报告，支持交互查看
- **批量分析模式**：支持分析多个配置文件并生成汇总报告
- **风险趋势追踪**：对比多次分析结果，输出风险变化趋势

## 技术栈

- **Node.js / TypeScript**：图引擎、CLI 报告生成器、API 服务器
- **Python**：数据模拟层、配置模板生成器
- **D3.js / Vis.js**：HTML 报告中的图可视化

## 核心模块

| 模块 | 说明 |
|------|------|
| `src/data-model.ts` | 数据节点、边、路径的类型定义 |
| `src/graph-engine.ts` | 有向图数据结构与基础操作 |
| `src/path-enumerator.ts` | BFS/DFS 路径枚举算法 |
| `src/risk-evaluator.ts` | 基于脱敏规则的风险评估引擎 |
| `src/cli-reporter.ts` | CLI 彩色报告生成器 |
| `src/html-reporter.ts` | HTML 可视化报告生成器 |
| `src/config-loader.ts` | YAML/JSON 配置加载器 |
| `src/api-server.ts` | 可选 HTTP API 服务器 |

## 目录结构

```
phi-leak-path-analyzer/
├── src/                    # TypeScript 源代码
├── config/                 # 节点和边的 YAML 配置
├── templates/              # HTML 报告模板
├── python/                 # Python 数据模拟层
├── data/                   # 演示数据和输出结果
├── tests/                  # 测试文件
└── README.md
```

## 快速开始

### 安装依赖

```bash
npm install
pip install -r requirements.txt
```

### 编译 TypeScript

```bash
npm run build
```

### 生成示例数据

```bash
cd python
python simulate_topology.py --output ../data/demo-topology.yaml
```

### 运行分析

```bash
# CLI 报告
node dist/index.js --config config/hospital-demo.yaml --output cli

# HTML 报告
node dist/index.js --config config/hospital-demo.yaml --output html --output-path report.html
```

## 使用示例

### CLI 分析

```bash
# 基本分析
node dist/index.js --config config/hospital-demo.yaml

# 指定风险阈值
node dist/index.js --config config/hospital-demo.yaml --risk-threshold 0.7

# 指定最大路径深度
node dist/index.js --config config/hospital-demo.yaml --max-depth 5

# 批量分析
node dist/index.js --batch --dir ./configs

# 风险趋势分析
node dist/index.js --trend --history-dir ./results
```

### HTML 报告

HTML 报告支持：
- 交互式图可视化（缩放、平移、节点拖拽）
- 点击节点查看详情
- 高风险路径标记
- CSV 导出
- 可打印样式

## 风险评估逻辑

系统根据以下因素评估路径风险：

1. **脱敏规则配置**：路径上是否有节点未配置脱敏规则
2. **访问控制**：路径上是否有节点缺少访问控制
3. **路径长度**：路径经过的节点越多，风险越高
4. **节点类型**：数据库、文件共享等核心节点风险更高

## 应用场景

- **等保合规检查**：满足《信息安全技术 网络安全等级保护》中对 PHI 数据保护的要求
- **等级评审准备**：生成 PHI 传播路径清单，支持评审材料准备
- **日常安全审计**：定期扫描发现新增的高风险传播路径
- **事件溯源分析**：分析 PHI 数据泄露的可能路径

## 开发说明

本项目采用 Node.js + TypeScript 开发，遵循以下规范：

- 所有源代码放在 `src/` 目录
- 配置文件使用 YAML 格式，放在 `config/` 目录
- HTML 模板放在 `templates/` 目录
- Python 脚本放在 `python/` 目录

## License

MIT

---

## 支持作者

如果您觉得这个项目对您有帮助，欢迎打赏支持！
Wechat:gdgdmp
![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| 币种 | 地址 |
|------|------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |