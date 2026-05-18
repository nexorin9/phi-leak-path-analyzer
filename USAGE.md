# PHI 泄露路径拓扑分析系统 - 详细使用文档

## 目录

- [安装](#安装)
- [快速开始](#快速开始)
- [命令参考](#命令参考)
- [配置说明](#配置说明)
- [输出格式](#输出格式)
- [高级用法](#高级用法)

---

## 安装

### 环境要求

- Node.js >= 16.0.0
- npm >= 8.0.0
- (可选) Python >= 3.8 用于生成演示数据

### 安装步骤

```bash
# 克隆或下载项目后，进入项目目录
cd phi-leak-path-analyzer

# 安装 Node.js 依赖
npm install

# (可选) 安装 Python 依赖用于生成演示数据
pip install -r requirements.txt

# 编译 TypeScript
npm run build
```

### 使用构建脚本（Linux/macOS）

```bash
chmod +x build.sh
./build.sh
```

---

## 快速开始

### 1. 使用预置演示配置

```bash
node dist/index.js --config config/hospital-demo.yaml
```

### 2. 生成并分析演示数据

```bash
# 使用 Python 生成随机演示拓扑
python python/simulate_topology.py --nodes 25 --edges 40 --output data

# 分析生成的数据
node dist/index.js --config data/full-topology.yaml
```

### 3. 生成 HTML 报告

```bash
node dist/index.js --config config/hospital-demo.yaml --output html --output-path report.html
```

---

## 命令参考

### 基本语法

```bash
phi-analyzer --config <path> [命令] [选项]
```

### 全局选项

| 选项 | 说明 | 默认值 |
|------|------|--------|
| `--config, -c` | 配置文件路径（必需） | - |
| `--output, -o` | 输出格式：`cli` 或 `html` | `cli` |
| `--output-path` | HTML 输出文件路径 | `phi-report.html` |
| `--risk-threshold, -r` | 风险评分阈值 (0-1) | `0.5` |
| `--max-depth, -d` | 最大路径深度 | `10` |
| `--help, -h` | 显示帮助信息 | - |

### 命令

#### analyze（默认）

执行路径分析并生成报告。

```bash
node dist/index.js --config config/hospital-demo.yaml
```

#### show-path

显示指定路径的详细信息。

```bash
node dist/index.js --config config/hospital-demo.yaml show-path --path-id path-1
```

#### list

以简洁格式列出所有路径。

```bash
node dist/index.js --config config/hospital-demo.yaml list
```

#### validate

验证配置文件格式和语义。

```bash
node dist/index.js --config config/hospital-demo.yaml validate
```

---

## 配置说明

### 节点配置 (nodes.yaml)

```yaml
nodes:
  - id: "db_1"                    # 唯一标识符
    type: "database"              # 节点类型
    name: "HIS数据库"             # 显示名称
    sanitization: false           # 是否已配置脱敏
    access_control: "role_based" # 访问控制方式
    contains_phi: true            # 是否包含 PHI
    is_external: false            # 是否为外部节点
```

### 边配置 (edges.yaml)

```yaml
edges:
  - id: "edge_1"
    from: "db_1"                 # 源节点 ID
    to: "api_1"                  # 目标节点 ID
    type: "db_query"             # 传播类型
    frequency: "high"            # 发生频率
```

### 节点类型

| 类型 | 说明 |
|------|------|
| `database` | 数据库（PHI 源头） |
| `file_share` | 文件共享 |
| `api_endpoint` | API 端点 |
| `mail_server` | 邮件服务器 |
| `external_export` | 外部导出点 |

### 边类型

| 类型 | 说明 |
|------|------|
| `db_query` | 数据库查询 |
| `file_copy` | 文件复制 |
| `api_call` | API 调用 |
| `mail_send` | 邮件发送 |
| `export_request` | 导出请求 |
| `data_sync` | 数据同步 |

---

## 输出格式

### CLI 报告示例

```
╔═══════════════════════════════════════════════════════════════════╗
║          PHI 泄露路径拓扑分析报告 - PHI Leak Path Analyzer          ║
╚═══════════════════════════════════════════════════════════════════╝

【风险摘要】
  总路径数:     15
  高风险路径:   8
  严重风险路径: 3
  无脱敏节点:   5

【风险分布】
  [██████████████░░░░░░░░░░░░░░░░░░░] 严重:3 高:5 低:7

【高风险路径详情】

  ┌─ 路径 #1 ───────────────────────────────────────────────────
  │ CRITICAL   分数: 0.956  ⚠ 无脱敏
  │ ───────────────────────────────────────────────────────────
  │ 节点链:
  │   ◆ HIS数据库              [database]  ✗ 无脱敏
  │   ▣ 病案存储共享           [file_share] ✗ 无脱敏
  │   ◇ 区域平台API            [api_endpoint] ✗ 无脱敏
  │   ⬛ 医保上传               [external_export] ✗ 无脱敏
  │ ───────────────────────────────────────────────────────────
  │ 长度: 4 节点
  │ ⚠ 无脱敏步骤: db_1 → file_1 → api_1 → export_1
  └───────────────────────────────────────────────────────────────
```

### HTML 报告

HTML 报告支持：
- 交互式图可视化（缩放、平移）
- 点击节点查看详情
- 高风险路径标记（红色边框）
- CSV 导出功能
- 可打印样式

---

## 高级用法

### 排序和筛选

#### 按风险等级排序

```bash
node dist/index.js --config config/hospital-demo.yaml --sort risk:desc
```

#### 仅显示前 10 条高风险路径

```bash
node dist/index.js --config config/hospital-demo.yaml --top-k 10
```

#### 筛选特定风险等级

```bash
node dist/index.js --config config/hospital-demo.yaml --filter risk-level=critical,high
```

#### 筛选特定节点类型

```bash
node dist/index.js --config config/hospital-demo.yaml --filter node-type=database,api
```

### 批量分析

```bash
node dist/index.js --batch --dir ./configs
```

### 风险趋势分析

```bash
node dist/index.js --trend --history-dir ./results
```

### 自定义风险阈值

```bash
# 仅显示高风险路径（评分 >= 0.7）
node dist/index.js --config config/hospital-demo.yaml --risk-threshold 0.7

# 仅显示严重风险路径（评分 >= 0.9）
node dist/index.js --config config/hospital-demo.yaml --risk-threshold 0.9
```

---

## 配置模板生成器

根据医院规模自动生成配置模板：

```bash
# 小型医院（~10 节点）
node dist/index.js --generate-template small

# 中型医院（~25 节点）
node dist/index.js --generate-template medium

# 大型医院（~50 节点）
node dist/index.js --generate-template large
```

---

## 故障排除

### 常见问题

**Q: 运行时提示 "Error loading config file"**
- 检查配置文件路径是否正确
- 验证 YAML 格式是否有效

**Q: TypeScript 编译报错**
- 确保 Node.js 版本 >= 16
- 运行 `npm install` 重新安装依赖

**Q: Python 数据生成失败**
- 确保 Python 版本 >= 3.8
- 安装必要依赖：`pip install pyyaml`

### 调试模式

添加 `--verbose` 获取详细输出：

```bash
node dist/index.js --config config/hospital-demo.yaml --verbose
```

---

## 许可证

MIT License

Copyright (c) 2024