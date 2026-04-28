import { Request, Response } from 'express';
import Scan from '../models/Scan';
import { ScannerService } from '../services/scanner.service';
import { generatePDFReport } from '../utils/reportGenerator';

export const startScan = async (req: Request, res: Response) => {
  const { targetUrl } = req.body;

  try {
    console.log(`🔍 Starting scan for: ${targetUrl}`);

    const [securityHeaders, xssIssues, sqliIssues, ports] = await Promise.all([
      ScannerService.checkSecurityHeaders(targetUrl),
      ScannerService.detectReflectedXSS(targetUrl),
      ScannerService.detectSQLInjection(targetUrl),
      ScannerService.scanCommonPorts(new URL(targetUrl).hostname)
    ]);

    const vulnerabilities = [...xssIssues, ...sqliIssues];

    const summary = {
      critical: vulnerabilities.filter(v => v.severity === 'Critical').length,
      high: vulnerabilities.filter(v => v.severity === 'High').length,
      medium: vulnerabilities.filter(v => v.severity === 'Medium').length,
      low: vulnerabilities.filter(v => v.severity === 'Low').length,
      total: vulnerabilities.length
    };

    const newScan = new Scan({
      targetUrl,
      vulnerabilities,
      ports,
      securityHeaders,
      summary
    });

    await newScan.save();

    res.status(200).json({
      success: true,
      message: "Scan completed successfully",
      scanId: newScan._id,
      data: newScan
    });

  } catch (error: any) {
    console.error("Scan Error:", error);
    res.status(500).json({
      success: false,
      message: "Scan failed",
      error: error.message
    });
  }
};

export const getScanHistory = async (req: Request, res: Response) => {
  try {
    const scans = await Scan.find()
      .sort({ scanDate: -1 })
      .limit(50)
      .select('-__v');

    res.json({ success: true, data: scans });
  } catch (error: any) {
    res.status(500).json({ success: false, message: error.message });
  }
};

export const getScanById = async (req: Request, res: Response) => {
  try {
    const scan = await Scan.findById(req.params.id);
    if (!scan) {
      return res.status(404).json({ success: false, message: "Scan not found" });
    }
    res.json({ success: true, data: scan });
  } catch (error: any) {
    res.status(500).json({ success: false, message: error.message });
  }
};

export const downloadReport = async (req: Request, res: Response) => {
  try {
    const scan = await Scan.findById(req.params.id);
    if (!scan) {
      return res.status(404).json({ success: false, message: "Scan not found" });
    }

    const pdfBuffer = await generatePDFReport(scan);

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename=scan-report-${scan._id}.pdf`);
    res.send(pdfBuffer);

  } catch (error: any) {
    res.status(500).json({ success: false, message: "Failed to generate report" });
  }
};