export interface Vulnerability {
  type: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  description: string;
  evidence?: string;
  remediation: string;
  payload?: string;
}

export interface PortResult {
  port: number;
  status: 'Open' | 'Closed';
  service?: string;
}

export interface SecurityHeader {
  name: string;
  status: string;
  severity: 'High' | 'Medium' | 'Low';
}

export interface ScanDocument {
  _id: string;
  targetUrl: string;
  scanDate: Date;
  vulnerabilities: Vulnerability[];
  ports: PortResult[];
  securityHeaders: SecurityHeader[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    total: number;
  };
}