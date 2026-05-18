/**
 * PHI Leak Path Analyzer - Configuration Template Generator
 * Generates typical PHI propagation topology templates based on hospital scale
 */

import { writeFileSync, mkdirSync, existsSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import type { DataNode, DataEdge, NodeType } from './data-model.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export type HospitalScale = 'small' | 'medium' | 'large';

// Node type to icon mapping for templates
const NODE_TYPE_ICONS: Record<NodeType, string> = {
  database: '🗄️',
  file_share: '📁',
  api_endpoint: '🔗',
  mail_server: '📧',
  export_point: '📤',
  application: '💻',
  user: '👤',
  external: '🌐'
};

/**
 * Generate template nodes based on hospital scale
 */
export function generateTemplateNodes(scale: HospitalScale): DataNode[] {
  const nodes: DataNode[] = [];

  if (scale === 'small') {
    // Small hospital: simplified topology
    nodes.push(
      {
        id: 'db-his',
        name: 'HIS 数据库',
        type: 'database',
        containsPHI: true,
        isExternal: false,
        deidentificationRules: ['mask_patient_id', 'mask_name'],
        description: '医院信息系统数据库'
      },
      {
        id: 'db-emr',
        name: '电子病历数据库',
        type: 'database',
        containsPHI: true,
        isExternal: false,
        deidentificationRules: ['mask_diagnosis', 'mask_name'],
        description: '电子病历系统数据库'
      },
      {
        id: 'app-his',
        name: 'HIS 应用服务器',
        type: 'application',
        containsPHI: true,
        isExternal: false,
        description: 'HIS 应用服务'
      },
      {
        id: 'file-share-reports',
        name: '报表文件共享',
        type: 'file_share',
        containsPHI: true,
        isExternal: false,
        description: '报表导出目录'
      },
      {
        id: 'export-usb',
        name: 'USB 导出点',
        type: 'export_point',
        containsPHI: true,
        isExternal: true,
        description: 'USB 数据导出'
      }
    );
  } else if (scale === 'medium') {
    // Medium hospital: adds more subsystems
    nodes.push(
      {
        id: 'db-his',
        name: 'HIS 数据库',
        type: 'database',
        containsPHI: true,
        isExternal: false,
        deidentificationRules: ['mask_patient_id', 'mask_name'],
        description: '医院信息系统数据库'
      },
      {
        id: 'db-emr',
        name: '电子病历数据库',
        type: 'database',
        containsPHI: true,
        isExternal: false,
        deidentificationRules: ['mask_diagnosis', 'mask_name'],
        description: '电子病历系统数据库'
      },
      {
        id: 'db-lis',
        name: 'LIS 数据库',
        type: 'database',
        containsPHI: true,
        isExternal: false,
        deidentificationRules: ['mask_test_results'],
        description: '检验信息系统数据库'
      },
      {
        id: 'db-pacs',
        name: 'PACS 数据库',
        type: 'database',
        containsPHI: true,
        isExternal: false,
        description: '影像归档与通信系统数据库'
      },
      {
        id: 'app-his',
        name: 'HIS 应用服务器',
        type: 'application',
        containsPHI: true,
        isExternal: false,
        description: 'HIS 应用服务'
      },
      {
        id: 'app-lis',
        name: 'LIS 应用服务器',
        type: 'application',
        containsPHI: true,
        isExternal: false,
        description: 'LIS 应用服务'
      },
      {
        id: 'api-portal',
        name: '患者门户 API',
        type: 'api_endpoint',
        containsPHI: true,
        isExternal: true,
        description: '互联网医院患者门户'
      },
      {
        id: 'mail-server',
        name: '邮件服务器',
        type: 'mail_server',
        containsPHI: false,
        isExternal: false,
        description: '医院邮件系统'
      },
      {
        id: 'file-share-reports',
        name: '报表文件共享',
        type: 'file_share',
        containsPHI: true,
        isExternal: false,
        description: '报表导出目录'
      },
      {
        id: 'file-share-backup',
        name: '备份文件共享',
        type: 'file_share',
        containsPHI: true,
        isExternal: false,
        description: '数据备份目录'
      },
      {
        id: 'export-usb',
        name: 'USB 导出点',
        type: 'export_point',
        containsPHI: true,
        isExternal: true,
        description: 'USB 数据导出'
      },
      {
        id: 'export-cloud',
        name: '云导出服务',
        type: 'export_point',
        containsPHI: true,
        isExternal: true,
        description: '云端数据同步'
      }
    );
  } else {
    // Large hospital: comprehensive topology with all subsystems
    nodes.push(
      {
        id: 'db-his',
        name: 'HIS 主数据库',
        type: 'database',
        containsPHI: true,
        isExternal: false,
        deidentificationRules: ['mask_patient_id', 'mask_name', 'mask_contact'],
        description: '医院信息系统核心数据库'
      },
      {
        id: 'db-emr',
        name: '电子病历数据库',
        type: 'database',
        containsPHI: true,
        isExternal: false,
        deidentificationRules: ['mask_diagnosis', 'mask_name', 'mask_history'],
        description: '电子病历系统数据库'
      },
      {
        id: 'db-lis',
        name: 'LIS 数据库',
        type: 'database',
        containsPHI: true,
        isExternal: false,
        deidentificationRules: ['mask_test_results', 'mask_specimen'],
        description: '检验信息系统数据库'
      },
      {
        id: 'db-pacs',
        name: 'PACS 数据库',
        type: 'database',
        containsPHI: true,
        isExternal: false,
        description: '影像归档与通信系统数据库'
      },
      {
        id: 'db-ris',
        name: 'RIS 数据库',
        type: 'database',
        containsPHI: true,
        isExternal: false,
        description: '放射信息系统数据库'
      },
      {
        id: 'db-pharmacy',
        name: '药库数据库',
        type: 'database',
        containsPHI: true,
        isExternal: false,
        description: '药品管理数据库'
      },
      {
        id: 'db-cost',
        name: '成本核算数据库',
        type: 'database',
        containsPHI: false,
        isExternal: false,
        description: '成本核算系统数据库'
      },
      {
        id: 'app-his',
        name: 'HIS 应用集群',
        type: 'application',
        containsPHI: true,
        isExternal: false,
        description: 'HIS 应用服务器集群'
      },
      {
        id: 'app-emr',
        name: '电子病历应用',
        type: 'application',
        containsPHI: true,
        isExternal: false,
        description: '病历书写应用服务'
      },
      {
        id: 'app-lis',
        name: 'LIS 应用服务器',
        type: 'application',
        containsPHI: true,
        isExternal: false,
        description: '检验系统应用服务'
      },
      {
        id: 'app-nursing',
        name: '护理信息系统',
        type: 'application',
        containsPHI: true,
        isExternal: false,
        description: '护理管理系统'
      },
      {
        id: 'app-portal',
        name: '患者服务门户',
        type: 'application',
        containsPHI: true,
        isExternal: true,
        description: '患者自助服务平台'
      },
      {
        id: 'api-reconciliation',
        name: '医保对账 API',
        type: 'api_endpoint',
        containsPHI: true,
        isExternal: true,
        description: '医保结算对账接口'
      },
      {
        id: 'api-insurance',
        name: '商业保险 API',
        type: 'api_endpoint',
        containsPHI: true,
        isExternal: true,
        description: '商保理赔接口'
      },
      {
        id: 'api-regional',
        name: '区域平台 API',
        type: 'api_endpoint',
        containsPHI: true,
        isExternal: true,
        description: '医联体数据交换接口'
      },
      {
        id: 'mail-server',
        name: '邮件服务器',
        type: 'mail_server',
        containsPHI: false,
        isExternal: false,
        description: '医院邮件系统'
      },
      {
        id: 'mail-relay',
        name: '邮件中继服务器',
        type: 'mail_server',
        containsPHI: false,
        isExternal: true,
        description: '邮件外发中继'
      },
      {
        id: 'file-share-reports',
        name: '报表文件共享',
        type: 'file_share',
        containsPHI: true,
        isExternal: false,
        description: '报表导出目录'
      },
      {
        id: 'file-share-backup',
        name: '备份存储',
        type: 'file_share',
        containsPHI: true,
        isExternal: false,
        description: '数据备份存储'
      },
      {
        id: 'file-share-research',
        name: '科研数据共享',
        type: 'file_share',
        containsPHI: true,
        isExternal: false,
        description: '科研数据中心'
      },
      {
        id: 'export-usb',
        name: 'USB 导出点',
        type: 'export_point',
        containsPHI: true,
        isExternal: true,
        description: 'USB 数据导出'
      },
      {
        id: 'export-cloud',
        name: '云存储导出',
        type: 'export_point',
        containsPHI: true,
        isExternal: true,
        description: '云端数据同步'
      },
      {
        id: 'export刻盘',
        name: '光盘刻录',
        type: 'export_point',
        containsPHI: true,
        isExternal: true,
        description: '数据光盘导出'
      },
      {
        id: 'external-insurance',
        name: '外部保险系统',
        type: 'external',
        containsPHI: true,
        isExternal: true,
        description: '商业保险公司系统'
      },
      {
        id: 'external-health-bureau',
        name: '卫健委平台',
        type: 'external',
        containsPHI: true,
        isExternal: true,
        description: '卫生健康委员会数据上报'
      }
    );
  }

  return nodes;
}

/**
 * Generate template edges based on hospital scale and nodes
 */
export function generateTemplateEdges(scale: HospitalScale, nodes: DataNode[]): DataEdge[] {
  const edges: DataEdge[] = [];
  const nodeIds = nodes.map(n => n.id);

  const getId = (prefix: string) => nodeIds.find(id => id.startsWith(prefix));

  if (scale === 'small') {
    const dbHis = getId('db-his');
    const dbEmr = getId('db-emr');
    const appHis = getId('app-his');
    const fileShare = getId('file-share');
    const exportUsb = getId('export');

    if (dbHis && appHis) edges.push({ id: 'e1', sourceId: dbHis, targetId: appHis, method: 'query', isMonitored: true, requiresAuth: true, description: 'HIS 数据库查询' });
    if (dbEmr && appHis) edges.push({ id: 'e2', sourceId: dbEmr, targetId: appHis, method: 'query', isMonitored: true, requiresAuth: true, description: '电子病历查询' });
    if (appHis && fileShare) edges.push({ id: 'e3', sourceId: appHis, targetId: fileShare, method: 'file_copy', isMonitored: false, requiresAuth: false, description: '报表生成' });
    if (fileShare && exportUsb) edges.push({ id: 'e4', sourceId: fileShare, targetId: exportUsb, method: 'manual', isMonitored: false, requiresAuth: false, description: 'USB 导出' });
  } else if (scale === 'medium') {
    const dbHis = getId('db-his');
    const dbEmr = getId('db-emr');
    const dbLis = getId('db-lis');
    const appHis = getId('app-his');
    const appLis = getId('app-lis');
    const apiPortal = getId('api-portal');
    const mailServer = getId('mail-server');
    const fileShare = getId('file-share-reports');
    const fileBackup = getId('file-share-backup');
    const exportUsb = getId('export-usb');
    const exportCloud = getId('export-cloud');

    if (dbHis && appHis) edges.push({ id: 'e1', sourceId: dbHis, targetId: appHis, method: 'query', isMonitored: true, requiresAuth: true, description: 'HIS 数据库查询' });
    if (dbEmr && appHis) edges.push({ id: 'e2', sourceId: dbEmr, targetId: appHis, method: 'query', isMonitored: true, requiresAuth: true, description: '电子病历查询' });
    if (dbLis && appLis) edges.push({ id: 'e3', sourceId: dbLis, targetId: appLis, method: 'query', isMonitored: true, requiresAuth: true, description: 'LIS 数据库查询' });
    if (appHis && fileShare) edges.push({ id: 'e4', sourceId: appHis, targetId: fileShare, method: 'file_copy', isMonitored: false, requiresAuth: false, description: '报表生成' });
    if (appHis && apiPortal) edges.push({ id: 'e5', sourceId: appHis, targetId: apiPortal, method: 'api_call', isMonitored: true, requiresAuth: true, description: '患者门户数据同步' });
    if (appLis && mailServer) edges.push({ id: 'e6', sourceId: appLis, targetId: mailServer, method: 'email', isMonitored: false, requiresAuth: false, description: '检验报告邮件发送' });
    if (fileShare && exportUsb) edges.push({ id: 'e7', sourceId: fileShare, targetId: exportUsb, method: 'manual', isMonitored: false, requiresAuth: false, description: 'USB 导出' });
    if (fileShare && exportCloud) edges.push({ id: 'e8', sourceId: fileShare, targetId: exportCloud, method: 'api_call', isMonitored: false, requiresAuth: false, description: '云端备份' });
    if (appHis && fileBackup) edges.push({ id: 'e9', sourceId: appHis, targetId: fileBackup, method: 'file_copy', isMonitored: false, requiresAuth: true, description: '数据备份' });
  } else {
    // Large hospital edges
    const dbHis = getId('db-his');
    const dbEmr = getId('db-emr');
    const dbLis = getId('db-lis');
    const dbPacs = getId('db-pacs');
    const dbRis = getId('db-ris');
    const dbPharmacy = getId('db-pharmacy');
    const appHis = getId('app-his');
    const appEmr = getId('app-emr');
    const appLis = getId('app-lis');
    const appNursing = getId('app-nursing');
    const appPortal = getId('app-portal');
    const apiReconciliation = getId('api-reconciliation');
    const apiInsurance = getId('api-insurance');
    const apiRegional = getId('api-regional');
    const mailServer = getId('mail-server');
    const mailRelay = getId('mail-relay');
    const fileShareReports = getId('file-share-reports');
    const fileBackup = getId('file-share-backup');
    const fileResearch = getId('file-share-research');
    const exportUsb = getId('export-usb');
    const exportCloud = getId('export-cloud');
    const export刻录 = getId('export-刻录');
    const externalInsurance = getId('external-insurance');
    const externalHealthBureau = getId('external-health-bureau');

    // Core database to application edges
    if (dbHis && appHis) edges.push({ id: 'e1', sourceId: dbHis, targetId: appHis, method: 'query', isMonitored: true, requiresAuth: true, description: 'HIS 核心业务查询' });
    if (dbEmr && appEmr) edges.push({ id: 'e2', sourceId: dbEmr, targetId: appEmr, method: 'query', isMonitored: true, requiresAuth: true, description: '电子病历数据查询' });
    if (dbLis && appLis) edges.push({ id: 'e3', sourceId: dbLis, targetId: appLis, method: 'query', isMonitored: true, requiresAuth: true, description: '检验系统查询' });
    if (dbPacs && appLis) edges.push({ id: 'e4', sourceId: dbPacs, targetId: appLis, method: 'query', isMonitored: true, requiresAuth: true, description: '影像报告关联查询' });
    if (dbRis && appLis) edges.push({ id: 'e5', sourceId: dbRis, targetId: appLis, method: 'query', isMonitored: true, requiresAuth: true, description: '放射预约查询' });
    if (dbHis && appNursing) edges.push({ id: 'e6', sourceId: dbHis, targetId: appNursing, method: 'query', isMonitored: true, requiresAuth: true, description: '护理系统数据同步' });
    if (dbPharmacy && appHis) edges.push({ id: 'e7', sourceId: dbPharmacy, targetId: appHis, method: 'query', isMonitored: true, requiresAuth: true, description: '药品库存查询' });

    // Application to API edges
    if (appHis && apiReconciliation) edges.push({ id: 'e8', sourceId: appHis, targetId: apiReconciliation, method: 'api_call', isMonitored: true, requiresAuth: true, description: '医保对账数据上报' });
    if (appHis && apiInsurance) edges.push({ id: 'e9', sourceId: appHis, targetId: apiInsurance, method: 'api_call', isMonitored: true, requiresAuth: true, description: '商业保险理赔接口' });
    if (appPortal && apiRegional) edges.push({ id: 'e10', sourceId: appPortal, targetId: apiRegional, method: 'api_call', isMonitored: true, requiresAuth: true, description: '区域医疗数据交换' });
    if (appEmr && apiReconciliation) edges.push({ id: 'e11', sourceId: appEmr, targetId: apiReconciliation, method: 'api_call', isMonitored: true, requiresAuth: true, description: '病历首页上传医保' });

    // Application to mail edges
    if (appLis && mailServer) edges.push({ id: 'e12', sourceId: appLis, targetId: mailServer, method: 'email', isMonitored: false, requiresAuth: false, description: '检验报告邮件' });
    if (mailServer && mailRelay) edges.push({ id: 'e13', sourceId: mailServer, targetId: mailRelay, method: 'email', isMonitored: false, requiresAuth: false, description: '邮件外发中继' });

    // Application to file share edges
    if (appHis && fileShareReports) edges.push({ id: 'e14', sourceId: appHis, targetId: fileShareReports, method: 'file_copy', isMonitored: false, requiresAuth: false, description: '运营报表生成' });
    if (appEmr && fileShareReports) edges.push({ id: 'e15', sourceId: appEmr, targetId: fileShareReports, method: 'file_copy', isMonitored: false, requiresAuth: false, description: '病案统计报表' });
    if (appHis && fileBackup) edges.push({ id: 'e16', sourceId: appHis, targetId: fileBackup, method: 'file_copy', isMonitored: false, requiresAuth: true, description: '数据备份' });
    if (appEmr && fileResearch) edges.push({ id: 'e17', sourceId: appEmr, targetId: fileResearch, method: 'file_copy', isMonitored: false, requiresAuth: false, description: '科研数据导出' });
    if (appLis && fileResearch) edges.push({ id: 'e18', sourceId: appLis, targetId: fileResearch, method: 'file_copy', isMonitored: false, requiresAuth: false, description: '检验科研数据导出' });

    // File share to export edges
    if (fileShareReports && exportUsb) edges.push({ id: 'e19', sourceId: fileShareReports, targetId: exportUsb, method: 'manual', isMonitored: false, requiresAuth: false, description: '报表 USB 导出' });
    if (fileShareReports && exportCloud) edges.push({ id: 'e20', sourceId: fileShareReports, targetId: exportCloud, method: 'api_call', isMonitored: false, requiresAuth: false, description: '报表云备份' });
    if (fileBackup && exportCloud) edges.push({ id: 'e21', sourceId: fileBackup, targetId: exportCloud, method: 'api_call', isMonitored: false, requiresAuth: false, description: '备份云端同步' });
    if (fileResearch && export刻录) edges.push({ id: 'e22', sourceId: fileResearch, targetId: export刻录, method: 'manual', isMonitored: false, requiresAuth: false, description: '科研数据光盘刻录' });
    if (fileShareReports && export刻录) edges.push({ id: 'e23', sourceId: fileShareReports, targetId: export刻录, method: 'manual', isMonitored: false, requiresAuth: false, description: '统计报表光盘存档' });

    // API to external edges
    if (apiReconciliation && externalInsurance) edges.push({ id: 'e24', sourceId: apiReconciliation, targetId: externalInsurance, method: 'api_call', isMonitored: true, requiresAuth: true, description: '医保结算数据上传' });
    if (apiInsurance && externalInsurance) edges.push({ id: 'e25', sourceId: apiInsurance, targetId: externalInsurance, method: 'api_call', isMonitored: true, requiresAuth: true, description: '商业保险数据交换' });
    if (apiRegional && externalHealthBureau) edges.push({ id: 'e26', sourceId: apiRegional, targetId: externalHealthBureau, method: 'api_call', isMonitored: true, requiresAuth: true, description: '医疗服务数据上报' });
  }

  return edges;
}

/**
 * Generate complete template configuration
 */
export function generateTemplateConfig(scale: HospitalScale): { nodes: DataNode[]; edges: DataEdge[] } {
  const nodes = generateTemplateNodes(scale);
  const edges = generateTemplateEdges(scale, nodes);
  return { nodes, edges };
}

/**
 * Save template to file
 */
export function saveTemplateToFile(scale: HospitalScale, outputPath: string): void {
  const config = generateTemplateConfig(scale);
  const yamlContent = yamlStringify(config);

  // Ensure directory exists
  const dir = dirname(outputPath);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
  }

  writeFileSync(outputPath, yamlContent, 'utf-8');
}

/**
 * Simple YAML stringifier for the template
 */
function yamlStringify(obj: any): string {
  const lines: string[] = [];

  function stringify(value: any, indent: number = 0): string {
    const spaces = '  '.repeat(indent);

    if (value === null || value === undefined) {
      return '';
    }

    if (Array.isArray(value)) {
      if (value.length === 0) return '[]';
      const items = value.map(item => stringify(item, indent + 1));
      return items.map(item => `\n${spaces}- ${item.substring(1)}`).join('');
    }

    if (typeof value === 'object') {
      const entries = Object.entries(value);
      if (entries.length === 0) return '{}';

      const result: string[] = [];
      for (const [key, val] of entries) {
        if (val === null || val === undefined) continue;

        if (typeof val === 'object') {
          const inner = stringify(val, indent + 1);
          if (Array.isArray(val)) {
            result.push(`${spaces}${key}: ${inner}`);
          } else {
            result.push(`${spaces}${key}:`);
            result.push(inner);
          }
        } else {
          const valStr = typeof val === 'string' ? val.replace(/'/g, "''") : String(val);
          result.push(`${spaces}${key}: ${valStr}`);
        }
      }
      return result.join('\n');
    }

    return String(value);
  }

  if (typeof obj === 'object' && !Array.isArray(obj)) {
    for (const [key, val] of Object.entries(obj)) {
      if (Array.isArray(val)) {
        lines.push(`${key}:`);
        for (const item of val) {
          if (typeof item === 'object') {
            lines.push(`  -`);
            for (const [k, v] of Object.entries(item)) {
              if (v === null || v === undefined) continue;
              if (Array.isArray(v)) {
                lines.push(`    ${k}:`);
                for (const arrItem of v) {
                  lines.push(`      - ${arrItem}`);
                }
              } else if (typeof v === 'object') {
                lines.push(`    ${k}:`);
                for (const [ok, ov] of Object.entries(v)) {
                  lines.push(`      ${ok}: ${ov}`);
                }
              } else {
                const vStr = typeof v === 'string' ? v.replace(/'/g, "''") : String(v);
                lines.push(`    ${k}: ${vStr}`);
              }
            }
          } else {
            const itemStr = typeof item === 'string' ? item.replace(/'/g, "''") : String(item);
            lines.push(`  - ${itemStr}`);
          }
        }
      } else if (typeof val === 'object' && val !== null) {
        lines.push(`${key}:`);
        lines.push(stringify(val, 1));
      } else {
        const valStr = typeof val === 'string' ? val.replace(/'/g, "''") : String(val);
        lines.push(`${key}: ${valStr}`);
      }
    }
  }

  return lines.join('\n');
}

/**
 * Get scale description in Chinese
 */
export function getScaleDescription(scale: HospitalScale): string {
  const descriptions: Record<HospitalScale, string> = {
    small: '小型医院（单院区，基础 HIS + 电子病历，节点数约 5 个）',
    medium: '中型医院（多科室，+ LIS + 患者门户，节点数约 12 个）',
    large: '大型医院（多院区，完整子系统 + 区域平台 + 医保对接，节点数约 25+ 个）'
  };
  return descriptions[scale];
}

/**
 * List available template scales
 */
export function listTemplateScales(): { scale: HospitalScale; description: string }[] {
  return [
    { scale: 'small', description: getScaleDescription('small') },
    { scale: 'medium', description: getScaleDescription('medium') },
    { scale: 'large', description: getScaleDescription('large') }
  ];
}