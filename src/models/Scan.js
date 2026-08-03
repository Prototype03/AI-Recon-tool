import mongoose from 'mongoose'

const ScanSchema = new mongoose.Schema({
  domain: {
    type: String,
    required: [true, 'Domain is required'],
    trim: true,
    lowercase: true,
  },
  status: {
    type: String,
    enum: ['queued', 'pending', 'subdomains', 'ports', 'tech', 'ssl', 'headers', 'robots', 'dns', 'cve', 'endpoints', 'analyzing', 'completed', 'failed'],
    default: 'queued',
  },
  progress: {
    type: Number,
    default: 0,
  },
  isPublic: {
    type: Boolean,
    default: false,
  },
  rawResults: {
    type: mongoose.Schema.Types.Mixed,
    default: {},
  },
  sslData: {
    type: Object,
    default: {},
  },
  headerData: {
    type: Array,
    default: [],
  },
  robotsData: {
    type: Object,
    default: {},
  },
  dnsData: {
    type: Array,
    default: [],
  },
  cveData: {
    type: Array,
    default: [],
  },
  aiSummary: {
    type: String,
    default: null,
  },
  riskRating: {
    type: String,
    enum: ['Low', 'Medium', 'High', 'Critical', null],
    default: null,
  },
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true,
    index: true,
  },
  createdAt: {
    type: Date,
    default: Date.now,
  },
})

export default mongoose.models.Scan || mongoose.model('Scan', ScanSchema)
