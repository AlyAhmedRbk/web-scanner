import axios from 'axios';
import net from 'net';

export class ScannerService {

  static async checkSecurityHeaders(url: string): Promise<any[]> {
    try {
      const response = await axios.get(url, { timeout: 10000 });
      const headers = response.headers;
      const issues: any[] = [];

      const requiredHeaders = [
        { name: 'Content-Security-Policy', key: 'content-security-policy', severity: 'Medium' },
        { name: 'Strict-Transport-Security', key: 'strict-transport-security', severity: 'High' },
        { name: 'X-Frame-Options', key: 'x-frame-options', severity: 'Medium' },
        { name: 'X-Content-Type-Options', key: 'x-content-type-options', severity: 'Low' },
      ];

      for (const header of requiredHeaders) {
        if (!headers[header.key]) {
          issues.push({
            name: header.name,
            status: 'Missing',
            severity: header.severity
          });
        }
      }

      return issues;
    } catch (error) {
      return [{ name: 'Security Headers', status: 'Check Failed', severity: 'Low' }];
    }
  }

  static async detectReflectedXSS(url: string): Promise<any[]> {
    const payloads = [
      "<script>alert('XSS')</script>",
      "\"><script>alert(1)</script>",
      "'><img src=x onerror=alert(1)>"
    ];

    const issues: any[] = [];

    for (const payload of payloads) {
      try {
        const testUrl = new URL(url);
        testUrl.searchParams.set('q', payload);   // Common parameter

        const response = await axios.get(testUrl.toString(), { timeout: 8000 });

        if (response.data.toLowerCase().includes(payload.toLowerCase().replace(/['"]/g, ''))) {
          issues.push({
            type: "Reflected XSS",
            severity: "High",
            description: "Reflected Cross-Site Scripting vulnerability detected",
            payload: payload,
            evidence: "Payload reflected in response body",
            remediation: "Use proper output encoding and implement Content-Security-Policy (CSP)"
          });
          break;
        }
      } catch (_) {}
    }
    return issues;
  }

  static async detectSQLInjection(url: string): Promise<any[]> {
    const payloads = ["' OR 1=1 --", "1' OR '1'='1", "'; DROP TABLE users;--"];
    const issues: any[] = [];

    for (const payload of payloads) {
      try {
        const testUrl = new URL(url);
        testUrl.searchParams.set('id', payload);

        const response = await axios.get(testUrl.toString(), { timeout: 12000 });

        if (/sql|mysql|syntax|error|exception/i.test(response.data)) {
          issues.push({
            type: "SQL Injection",
            severity: "Critical",
            description: "Potential SQL Injection vulnerability detected",
            payload,
            evidence: "Database error or anomaly detected",
            remediation: "Use prepared statements, parameterized queries, and ORM"
          });
        }
      } catch (_) {}
    }
    return issues;
  }

  static async scanCommonPorts(hostname: string): Promise<any[]> {
    const ports = [21, 22, 80, 443, 3306, 5432, 6379, 8080, 27017];
    const results: any[] = [];

    for (const port of ports) {
      const isOpen = await new Promise<boolean>((resolve) => {
        const socket = new net.Socket();
        socket.setTimeout(1800);

        socket.on('connect', () => {
          resolve(true);
          socket.destroy();
        });

        socket.on('timeout', () => {
          resolve(false);
          socket.destroy();
        });

        socket.on('error', () => {
          resolve(false);
        });

        socket.connect(port, hostname);
      });

      results.push({
        port,
        status: isOpen ? 'Open' : 'Closed',
        service: isOpen ? this.getServiceName(port) : undefined
      });
    }
    return results;
  }

  private static getServiceName(port: number): string {
    const map: { [key: number]: string } = {
      21: 'FTP', 22: 'SSH', 80: 'HTTP', 443: 'HTTPS',
      3306: 'MySQL', 5432: 'PostgreSQL', 6379: 'Redis', 27017: 'MongoDB'
    };
    return map[port] || 'Unknown';
  }
}