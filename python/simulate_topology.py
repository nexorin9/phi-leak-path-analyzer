#!/usr/bin/env python3
"""
PHI 传播拓扑数据模拟器
用于生成示例医院 PHI 传播拓扑配置数据
"""

import random
import yaml
from pathlib import Path
from typing import Any


# 节点类型定义
NODE_TYPES = {
    "database": {
        "label": "数据库",
        "risk_level": "critical",
        "default_sanitization": False,
        "examples": ["HIS数据库", "LIS数据库", "PACS数据库", "EMR数据库", "医保结算数据库"]
    },
    "file_share": {
        "label": "文件共享",
        "risk_level": "high",
        "default_sanitization": False,
        "examples": ["病案存储共享", "报表导出目录", "数据备份目录"]
    },
    "api_endpoint": {
        "label": "API端点",
        "risk_level": "high",
        "default_sanitization": False,
        "examples": ["HIS REST API", "区域平台API", "第三方健康平台接口"]
    },
    "mail_server": {
        "label": "邮件服务器",
        "risk_level": "medium",
        "default_sanitization": True,
        "examples": ["医院邮件服务器", "自动报告邮件"]
    },
    "external_export": {
        "label": "外部导出点",
        "risk_level": "critical",
        "default_sanitization": False,
        "examples": ["医保上传", "公卫上报", "科研数据导出"]
    }
}

# 边类型定义
EDGE_TYPES = {
    "db_query": {
        "label": "数据库查询",
        "description": "从数据库读取数据"
    },
    "file_copy": {
        "label": "文件复制",
        "description": "将文件复制到目标位置"
    },
    "api_call": {
        "label": "API调用",
        "description": "通过API传输数据"
    },
    "mail_send": {
        "label": "邮件发送",
        "description": "通过邮件发送数据"
    },
    "export_request": {
        "label": "导出请求",
        "description": "响应外部数据导出请求"
    },
    "data_sync": {
        "label": "数据同步",
        "description": "系统间数据同步"
    }
}


def generate_nodes(count: int = 20) -> list[dict[str, Any]]:
    """生成节点配置"""
    nodes = []
    node_id = 1

    # 生成数据库节点 (3-5个)
    for i in range(random.randint(3, 5)):
        nodes.append({
            "id": f"db_{node_id}",
            "type": "database",
            "name": random.choice(NODE_TYPES["database"]["examples"]),
            "sanitization": False,
            "access_control": "role_based",
            "description": f"存储敏感患者数据"
        })
        node_id += 1

    # 生成文件共享节点 (3-4个)
    for i in range(random.randint(3, 4)):
        nodes.append({
            "id": f"file_{node_id}",
            "type": "file_share",
            "name": random.choice(NODE_TYPES["file_share"]["examples"]),
            "sanitization": False,
            "access_control": "acl",
            "description": "用于文件交换和存储"
        })
        node_id += 1

    # 生成API端点节点 (4-6个)
    for i in range(random.randint(4, 6)):
        nodes.append({
            "id": f"api_{node_id}",
            "type": "api_endpoint",
            "name": random.choice(NODE_TYPES["api_endpoint"]["examples"]),
            "sanitization": False,
            "access_control": "api_key",
            "description": "对外数据接口"
        })
        node_id += 1

    # 生成邮件服务器节点 (1-2个)
    for i in range(random.randint(1, 2)):
        nodes.append({
            "id": f"mail_{node_id}",
            "type": "mail_server",
            "name": random.choice(NODE_TYPES["mail_server"]["examples"]),
            "sanitization": True,
            "access_control": "smtp_auth",
            "description": "邮件发送服务"
        })
        node_id += 1

    # 生成外部导出点节点 (3-5个)
    for i in range(random.randint(3, 5)):
        nodes.append({
            "id": f"export_{node_id}",
            "type": "external_export",
            "name": random.choice(NODE_TYPES["external_export"]["examples"]),
            "sanitization": False,
            "access_control": "manual_review",
            "description": "外部数据交换节点"
        })
        node_id += 1

    # 生成中间处理节点 (2-3个)
    for i in range(random.randint(2, 3)):
        nodes.append({
            "id": f"proc_{node_id}",
            "type": "file_share",
            "name": f"数据处理节点_{node_id}",
            "sanitization": False,
            "access_control": "internal",
            "description": "数据加工处理环节"
        })
        node_id += 1

    return nodes[:count]


def generate_edges(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """生成边配置"""
    edges = []
    edge_id = 1

    # 获取各类型节点
    db_nodes = [n["id"] for n in nodes if n["type"] == "database"]
    file_nodes = [n["id"] for n in nodes if n["type"] == "file_share"]
    api_nodes = [n["id"] for n in nodes if n["type"] == "api_endpoint"]
    export_nodes = [n["id"] for n in nodes if n["type"] == "external_export"]
    mail_nodes = [n["id"] for n in nodes if n["type"] == "mail_server"]
    proc_nodes = [n["id"] for n in nodes if "proc" in n["id"] or "file" in n["id"] and n["type"] == "file_share"]

    # 数据库 -> 文件共享 (常见场景)
    for db in db_nodes[:3]:
        for file_node in random.sample(file_nodes, min(2, len(file_nodes))):
            edges.append({
                "id": f"edge_{edge_id}",
                "from": db,
                "to": file_node,
                "type": "db_query",
                "description": "查询结果导出到共享目录",
                "frequency": random.choice(["high", "medium", "low"])
            })
            edge_id += 1

    # 数据库 -> API (数据上报场景)
    for db in db_nodes[:2]:
        for api in random.sample(api_nodes, min(2, len(api_nodes))):
            edges.append({
                "id": f"edge_{edge_id}",
                "from": db,
                "to": api,
                "type": "api_call",
                "description": "数据库数据推送到API",
                "frequency": random.choice(["medium", "low"])
            })
            edge_id += 1

    # 文件共享 -> API
    for file_node in random.sample(file_nodes, min(3, len(file_nodes))):
        for api in random.sample(api_nodes, min(2, len(api_nodes))):
            if random.random() > 0.5:
                edges.append({
                    "id": f"edge_{edge_id}",
                    "from": file_node,
                    "to": api,
                    "type": "api_call",
                    "description": "文件数据通过API转发",
                    "frequency": random.choice(["low"])
                })
                edge_id += 1

    # 文件共享 -> 外部导出 (手动导出场景)
    for file_node in random.sample(file_nodes, min(3, len(file_nodes))):
        for export in random.sample(export_nodes, min(2, len(export_nodes))):
            edges.append({
                "id": f"edge_{edge_id}",
                "from": file_node,
                "to": export,
                "type": "export_request",
                "description": "文件数据导出到外部系统",
                "frequency": random.choice(["medium", "low"])
            })
            edge_id += 1

    # API -> 外部导出
    for api in random.sample(api_nodes, min(3, len(api_nodes))):
        for export in random.sample(export_nodes, min(2, len(export_nodes))):
            if random.random() > 0.4:
                edges.append({
                    "id": f"edge_{edge_id}",
                    "from": api,
                    "to": export,
                    "type": "export_request",
                    "description": "API数据直接导出",
                    "frequency": random.choice(["high", "medium"])
                })
                edge_id += 1

    # 邮件服务器作为中间节点
    for file_node in random.sample(file_nodes, min(2, len(file_nodes))):
        for mail in mail_nodes:
            edges.append({
                "id": f"edge_{edge_id}",
                "from": file_node,
                "to": mail,
                "type": "mail_send",
                "description": "文件数据通过邮件发送",
                "frequency": random.choice(["low"])
            })
            edge_id += 1

    # 处理节点作为中间环节
    for file_node in random.sample(file_nodes, min(2, len(file_nodes))):
        for proc in proc_nodes:
            edges.append({
                "id": f"edge_{edge_id}",
                "from": file_node,
                "to": proc,
                "type": "file_copy",
                "description": "文件数据进入处理环节",
                "frequency": random.choice(["medium"])
            })
            edge_id += 1

    # 处理节点 -> API / 导出
    for proc in proc_nodes:
        for api in random.sample(api_nodes, min(2, len(api_nodes))):
            edges.append({
                "id": f"edge_{edge_id}",
                "from": proc,
                "to": api,
                "type": "api_call",
                "description": "处理后数据通过API发送",
                "frequency": random.choice(["medium", "low"])
            })
            edge_id += 1

        for export in random.sample(export_nodes, min(2, len(export_nodes))):
            edges.append({
                "id": f"edge_{edge_id}",
                "from": proc,
                "to": export,
                "type": "export_request",
                "description": "处理后数据导出",
                "frequency": random.choice(["medium"])
            })
            edge_id += 1

    return edges


def generate_topology(node_count: int = 25, edge_count: int = 40) -> dict[str, Any]:
    """生成完整拓扑配置"""
    nodes = generate_nodes(node_count)
    edges = generate_edges(nodes)

    return {
        "topology": {
            "name": "医院PHI传播拓扑",
            "description": "模拟医院信息系统PHI数据传播路径",
            "version": "1.0"
        },
        "nodes": nodes,
        "edges": edges
    }


def save_config(config: dict[str, Any], output_dir: Path) -> None:
    """保存配置文件到指定目录"""
    output_dir.mkdir(parents=True, exist_ok=True)

    # 保存 nodes
    nodes_data = {
        "topology_name": config["topology"]["name"],
        "description": config["topology"]["description"],
        "nodes": config["nodes"]
    }
    nodes_file = output_dir / "nodes.yaml"
    with open(nodes_file, "w", encoding="utf-8") as f:
        yaml.dump(nodes_data, f, allow_unicode=True, default_flow_style=False)
    print(f"已生成节点配置: {nodes_file}")

    # 保存 edges
    edges_data = {
        "topology_name": config["topology"]["name"],
        "description": "节点间数据传播关系",
        "edges": config["edges"]
    }
    edges_file = output_dir / "edges.yaml"
    with open(edges_file, "w", encoding="utf-8") as f:
        yaml.dump(edges_data, f, allow_unicode=True, default_flow_style=False)
    print(f"已生成边配置: {edges_file}")

    # 保存完整配置
    full_file = output_dir / "full-topology.yaml"
    with open(full_file, "w", encoding="utf-8") as f:
        yaml.dump(config, f, allow_unicode=True, default_flow_style=False)
    print(f"已生成完整拓扑: {full_file}")


def main():
    """主函数"""
    import argparse

    parser = argparse.ArgumentParser(description="生成医院PHI传播拓扑模拟数据")
    parser.add_argument("--nodes", type=int, default=25, help="节点数量 (默认: 25)")
    parser.add_argument("--edges", type=int, default=40, help="边数量 (默认: 40)")
    parser.add_argument("--output", type=str, default="data", help="输出目录 (默认: data)")

    args = parser.parse_args()

    # 获取项目根目录 (python/ 的父目录)
    script_dir = Path(__file__).parent.parent
    output_dir = script_dir / args.output

    print(f"正在生成 PHI 传播拓扑数据...")
    print(f"节点数: {args.nodes}, 边数 (预估): {args.edges}")

    config = generate_topology(args.nodes, args.edges)
    save_config(config, output_dir)

    print(f"\n生成完成! 配置文件位于: {output_dir}")
    print(f"使用示例: node dist/index.js --config {output_dir / 'full-topology.yaml'}")


if __name__ == "__main__":
    main()