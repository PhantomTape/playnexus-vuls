export interface VulsResult {
  id: string;
  target: string;
  startTime: Date;
  endTime?: Date;
  duration?: number;
  servers: VulsServer[];
  vulnerabilities: VulsVulnerability[];
  status: 'running' | 'completed' | 'stopped' | 'error';
  progress: number;
  error?: string;
}

export interface VulsServer {
  host: string;
  os?: string;
  kernel?: string;
  packages: VulsPackage[];
  timestamp: Date;
}

export interface VulsPackage {
  name: string;
  version: string;
  vulnerabilities: VulsVulnerability[];
}

export interface VulsVulnerability {
  id: string;
  cveId: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  title: string;
  description: string;
  affectedPackages: string[];
  fixedIn?: string;
  references?: string[];
  cvss?: number;
  timestamp: Date;
}

export interface VulsOptions {
  target: string;
  user?: string;
  keyPath?: string;
  password?: string;
  port?: number;
  scanMode?: 'fast' | 'deep' | 'offline';
  reportFormat?: string;
  cvss?: number;
  ignoreUnscored?: boolean;
  timeout?: number;
  verbose?: boolean;
}

