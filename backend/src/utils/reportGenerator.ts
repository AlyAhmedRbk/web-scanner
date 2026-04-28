// backend/src/utils/reportGenerator.ts
import PDFDocument from 'pdfkit';   // Keep this for now (we'll fix types if needed)

export const generatePDFReport = (scan: any): Promise<Buffer> => {
  return new Promise((resolve, reject) => {
    try {
      const doc = new PDFDocument({ margin: 50 });
      const chunks: Buffer[] = [];

      doc.on('data', (chunk) => chunks.push(chunk));
      doc.on('end', () => resolve(Buffer.concat(chunks)));
      doc.on('error', (err) => reject(err));

      // Header
      doc.fontSize(20).text('Web Vulnerability Scan Report', { align: 'center' });
      doc.moveDown();

      doc.fontSize(12).text(`Target: ${scan.targetUrl}`);
      doc.text(`Scan Date: ${new Date(scan.scanDate).toLocaleString()}`);
      doc.moveDown();

      // Summary
      doc.fontSize(16).text('Scan Summary', { underline: true });
      doc.moveDown(0.5);

      const summary = scan.summary || {};
      doc.fontSize(12).text(
        `Critical: ${summary.critical || 0} | ` +
        `High: ${summary.high || 0} | ` +
        `Medium: ${summary.medium || 0} | ` +
        `Total: ${summary.total || 0}`
      );

      doc.moveDown();

      // Vulnerabilities Section
      doc.fontSize(16).text('Detected Vulnerabilities', { underline: true });
      doc.moveDown(0.5);

      if (scan.vulnerabilities && scan.vulnerabilities.length > 0) {
        scan.vulnerabilities.forEach((vuln: any, index: number) => {
          doc.fontSize(14).text(`${index + 1}. ${vuln.type} (${vuln.severity})`);
          doc.fontSize(11).text(`Description: ${vuln.description}`);
          doc.text(`Remediation: ${vuln.remediation}`);
          if (vuln.payload) {
            doc.text(`Test Payload: ${vuln.payload}`);
          }
          doc.moveDown(0.8);
        });
      } else {
        doc.fontSize(12).text('No vulnerabilities detected.');
      }

      // Ports Section
      doc.moveDown();
      doc.fontSize(16).text('Open Ports', { underline: true });
      doc.moveDown(0.5);

      if (scan.ports && scan.ports.length > 0) {
        scan.ports.forEach((p: any) => {
          doc.fontSize(11).text(`Port ${p.port} - ${p.status} ${p.service ? `(${p.service})` : ''}`);
        });
      }

      doc.end();
    } catch (error) {
      reject(error);
    }
  });
};