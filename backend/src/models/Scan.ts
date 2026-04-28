import mongoose from 'mongoose';

const ScanSchema = new mongoose.Schema({
  targetUrl: { 
    type: String, 
    required: true 
  },
  scanDate: { 
    type: Date, 
    default: Date.now 
  },
  vulnerabilities: [{
    type: { type: String },
    severity: { type: String },
    description: String,
    evidence: String,
    remediation: String,
    payload: String
  }],
  ports: [{
    port: Number,
    status: String,
    service: String
  }],
  securityHeaders: [{
    name: String,
    status: String,
    severity: String
  }],
  summary: {
    critical: Number,
    high: Number,
    medium: Number,
    low: Number,
    total: Number
  }
}, { timestamps: true });

export default mongoose.model('Scan', ScanSchema);