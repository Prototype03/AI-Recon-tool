'use client'

import { useState, useEffect, useCallback } from 'react'
import { useSession } from 'next-auth/react'
import { useRouter, useParams } from 'next/navigation'
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from 'recharts'
import Navbar from '@/components/Navbar'
import RiskBadge from '@/components/RiskBadge'
import LoadingSpinner from '@/components/LoadingSpinner'
import styles from './page.module.css'

const PORT_SERVICES = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
  53: 'DNS', 80: 'HTTP', 443: 'HTTPS', 3000: 'Dev Server',
  3306: 'MySQL', 5432: 'PostgreSQL', 6379: 'Redis',
  8080: 'HTTP-Alt', 8443: 'HTTPS-Alt', 27017: 'MongoDB',
}

const PORT_RISK = {
  21: 9, 22: 7, 23: 10, 25: 6, 53: 5, 80: 5, 443: 3,
  3000: 9, 3306: 8, 5432: 8, 6379: 9, 8080: 6, 8443: 4, 27017: 9,
}

const RECON_STEPS = [
  'subdomains', 'ports', 'tech', 'ssl', 'headers',
  'robots', 'dns', 'cve', 'endpoints', 'analyzing',
]

const STATUS_COLORS = {
  queued: '#64748b', pending: '#64748b', subdomains: '#6366f1',
  ports: '#6366f1', tech: '#6366f1', ssl: '#6366f1',
  headers: '#6366f1', robots: '#6366f1', dns: '#6366f1',
  cve: '#6366f1', endpoints: '#6366f1', analyzing: '#f59e0b',
  completed: '#22c55e', failed: '#ef4444',
}

function cvssColor(score) {
  if (score === null || score === undefined) return '#64748b'
  if (score >= 10) return '#dc2626'
  if (score >= 7) return '#f97316'
  if (score >= 4) return '#f59e0b'
  return '#22c55e'
}

function parseAISummary(text) {
  if (!text) return null
  const riskMatch = text.match(/RISK_RATING:\s*(.+?)(?:\n|$)/i)
  const summaryMatch = text.match(/SUMMARY:\s*([\s\S]+?)(?=TOP_ATTACK_VECTORS:|$)/i)
  const attackMatch = text.match(/TOP_ATTACK_VECTORS:\s*([\s\S]+?)(?=NOTABLE_FINDINGS:|$)/i)
  const findingsMatch = text.match(/NOTABLE_FINDINGS:\s*([\s\S]+?)(?=RECOMMENDED_NEXT_STEPS:|$)/i)
  const nextStepsMatch = text.match(/RECOMMENDED_NEXT_STEPS:\s*([\s\S]+?)$/i)
  return {
    riskRating: riskMatch?.[1]?.trim() ?? '',
    summary: summaryMatch?.[1]?.trim() ?? text,
    attackVectors: attackMatch?.[1]?.trim().split('\n').map((s) => s.trim()).filter(Boolean) ?? [],
    notableFindings: findingsMatch?.[1]?.trim().split('\n').map((s) => s.trim()).filter(Boolean) ?? [],
    nextSteps: nextStepsMatch?.[1]?.trim().split('\n').map((s) => s.trim()).filter(Boolean) ?? [],
  }
}

async function exportPDF(scan, parsedSummary) {
  const { jsPDF } = await import('jspdf')
  const { default: autoTable } = await import('jspdf-autotable')

  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' })
  const pageWidth = doc.internal.pageSize.getWidth()
  const accent = [99, 102, 241]
  const dark = [18, 18, 26]

  // Header background
  doc.setFillColor(...dark)
  doc.rect(0, 0, pageWidth, 40, 'F')

  doc.setFontSize(20)
  doc.setTextColor(255, 255, 255)
  doc.setFont('helvetica', 'bold')
  doc.text(scan.domain, 15, 18)

  doc.setFontSize(10)
  doc.setTextColor(165, 180, 252)
  doc.text(`Risk: ${scan.riskRating || 'N/A'}  |  Scan Date: ${new Date(scan.createdAt).toLocaleDateString()}`, 15, 28)
  doc.text('Bug Bounty Recon Tool — Full Scan Report', 15, 36)

  let y = 50

  const sectionTitle = (title) => {
    doc.setFillColor(...accent)
    doc.rect(0, y - 4, pageWidth, 8, 'F')
    doc.setFontSize(11)
    doc.setTextColor(255, 255, 255)
    doc.setFont('helvetica', 'bold')
    doc.text(title, 15, y + 1)
    y += 10
    doc.setTextColor(30, 30, 50)
    doc.setFont('helvetica', 'normal')
    doc.setFontSize(9)
  }

  const checkY = (needed = 20) => {
    if (y + needed > 280) { doc.addPage(); y = 15 }
  }

  // AI Summary
  if (parsedSummary?.summary) {
    checkY(30)
    sectionTitle('AI Summary')
    const lines = doc.splitTextToSize(parsedSummary.summary, pageWidth - 30)
    doc.setTextColor(50, 50, 80)
    doc.text(lines, 15, y)
    y += lines.length * 5 + 8
  }

  // Subdomains
  if (scan.rawResults?.subdomains?.length > 0) {
    checkY(30)
    sectionTitle('Subdomains')
    autoTable(doc, {
      startY: y,
      head: [['Subdomain']],
      body: scan.rawResults.subdomains.map((s) => [s]),
      theme: 'striped',
      headStyles: { fillColor: accent },
      styles: { fontSize: 8, cellPadding: 2 },
      margin: { left: 15, right: 15 },
    })
    y = doc.lastAutoTable.finalY + 8
  }

  // Open Ports
  if (scan.rawResults?.ports?.length > 0) {
    checkY(30)
    sectionTitle('Open Ports')
    autoTable(doc, {
      startY: y,
      head: [['Port', 'Service', 'Risk Level']],
      body: scan.rawResults.ports.map((port) => [
        port,
        PORT_SERVICES[port] ?? 'Unknown',
        `${PORT_RISK[port] ?? 5}/10`,
      ]),
      theme: 'striped',
      headStyles: { fillColor: accent },
      styles: { fontSize: 8, cellPadding: 2 },
      margin: { left: 15, right: 15 },
    })
    y = doc.lastAutoTable.finalY + 8
  }

  // Security Headers
  if (scan.headerData?.length > 0) {
    checkY(30)
    sectionTitle('Security Headers')
    autoTable(doc, {
      startY: y,
      head: [['Header', 'Status', 'Risk if Missing']],
      body: scan.headerData.map((h) => [
        h.header,
        h.present ? '✓ Present' : '✗ Missing',
        h.risk,
      ]),
      theme: 'striped',
      headStyles: { fillColor: accent },
      styles: { fontSize: 8, cellPadding: 2 },
      columnStyles: { 1: { halign: 'center' } },
      margin: { left: 15, right: 15 },
    })
    y = doc.lastAutoTable.finalY + 8
  }

  // CVE Findings
  if (scan.cveData?.length > 0) {
    checkY(30)
    sectionTitle('CVE Findings')
    const rows = []
    for (const entry of scan.cveData) {
      for (const cve of entry.cves) {
        rows.push([entry.tech, cve.id, (cve.cvss ?? 'N/A').toString(), cve.summary?.slice(0, 80) ?? ''])
      }
    }
    if (rows.length > 0) {
      autoTable(doc, {
        startY: y,
        head: [['Tech', 'CVE ID', 'CVSS', 'Summary']],
        body: rows,
        theme: 'striped',
        headStyles: { fillColor: accent },
        styles: { fontSize: 7, cellPadding: 2 },
        columnStyles: { 3: { cellWidth: 80 } },
        margin: { left: 15, right: 15 },
      })
      y = doc.lastAutoTable.finalY + 8
    }
  }

  // DNS Records
  if (scan.dnsData?.length > 0) {
    checkY(30)
    sectionTitle('DNS Records')
    autoTable(doc, {
      startY: y,
      head: [['Type', 'Value']],
      body: scan.dnsData.map((r) => [r.type, r.value]),
      theme: 'striped',
      headStyles: { fillColor: accent },
      styles: { fontSize: 8, cellPadding: 2 },
      margin: { left: 15, right: 15 },
    })
    y = doc.lastAutoTable.finalY + 8
  }

  // Robots.txt
  if (scan.robotsData?.disallowed?.length > 0) {
    checkY(30)
    sectionTitle('Robots.txt Disallowed Paths')
    autoTable(doc, {
      startY: y,
      head: [['Disallowed Path']],
      body: scan.robotsData.disallowed.map((p) => [p]),
      theme: 'striped',
      headStyles: { fillColor: accent },
      styles: { fontSize: 8, cellPadding: 2 },
      margin: { left: 15, right: 15 },
    })
    y = doc.lastAutoTable.finalY + 8
  }

  // Footer
  const pageCount = doc.internal.getNumberOfPages()
  for (let i = 1; i <= pageCount; i++) {
    doc.setPage(i)
    doc.setFontSize(7)
    doc.setTextColor(150, 150, 170)
    doc.text(
      `Generated by Recon Tool | Page ${i} of ${pageCount}`,
      pageWidth / 2,
      295,
      { align: 'center' }
    )
  }

  const date = new Date().toISOString().split('T')[0]
  doc.save(`recon-${scan.domain}-${date}.pdf`)
}

export default function ScanDetail() {
  const { data: session, status } = useSession()
  const router = useRouter()
  const params = useParams()

  const [scan, setScan] = useState(null)
  const [pageLoading, setPageLoading] = useState(true)
  const [pageError, setPageError] = useState('')
  const [activeTab, setActiveTab] = useState('subdomains')
  const [rescanning, setRescanning] = useState(false)
  const [sharing, setSharing] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [shareMsg, setShareMsg] = useState('')

  useEffect(() => {
    if (status === 'unauthenticated') router.replace('/')
  }, [status, router])

  const fetchScan = useCallback(async () => {
    try {
      const res = await fetch(`/api/scans/${params.id}`)
      if (res.status === 404) { setPageError('Scan not found.'); return }
      if (!res.ok) throw new Error('Fetch failed')
      const data = await res.json()
      setScan(data)
    } catch {
      setPageError('Failed to load scan data.')
    } finally {
      setPageLoading(false)
    }
  }, [params.id])

  useEffect(() => {
    if (status === 'authenticated') fetchScan()
  }, [status, fetchScan])

  useEffect(() => {
    if (!scan) return
    if (scan.status === 'completed' || scan.status === 'failed') return
    const interval = setInterval(fetchScan, 3000)
    return () => clearInterval(interval)
  }, [scan?.status, fetchScan])

  const handleRescan = async () => {
    setRescanning(true)
    try {
      const res = await fetch(`/api/scans/${params.id}/rescan`, { method: 'POST' })
      if (!res.ok) throw new Error('Rescan failed')
      const data = await res.json()
      setScan(data)
      setActiveTab('subdomains')
    } catch (err) {
      alert('Failed to start rescan: ' + err.message)
    } finally {
      setRescanning(false)
    }
  }

  const handleShare = async () => {
    setSharing(true)
    try {
      const newPublic = !scan.isPublic
      const res = await fetch(`/api/scans/${params.id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ isPublic: newPublic }),
      })
      if (!res.ok) throw new Error('Share toggle failed')
      const data = await res.json()
      setScan(data)
      if (newPublic) {
        const link = `${window.location.origin}/public/scan/${params.id}`
        await navigator.clipboard.writeText(link).catch(() => {})
        setShareMsg('Public link copied to clipboard!')
        setTimeout(() => setShareMsg(''), 3000)
      }
    } catch (err) {
      alert('Failed to toggle sharing: ' + err.message)
    } finally {
      setSharing(false)
    }
  }

  const handleExportPDF = async () => {
    setExporting(true)
    try {
      await exportPDF(scan, parsedSummary)
    } catch (err) {
      alert('PDF export failed: ' + err.message)
    } finally {
      setExporting(false)
    }
  }

  if (status === 'loading' || pageLoading) {
    return (
      <div className={styles.page}>
        <Navbar />
        <div className={styles.centerWrap}>
          <LoadingSpinner size="large" />
          <p className={styles.loadingText}>Loading scan…</p>
        </div>
      </div>
    )
  }

  if (pageError) {
    return (
      <div className={styles.page}>
        <Navbar />
        <div className={styles.centerWrap}>
          <p className={styles.errorText}>{pageError}</p>
          <button onClick={() => router.push('/dashboard')} className={styles.backBtn}>
            ← Back to Dashboard
          </button>
        </div>
      </div>
    )
  }

  if (!scan) return null

  const parsedSummary = scan.aiSummary ? parseAISummary(scan.aiSummary) : null
  const progress = scan.progress ?? 0
  const isRunning = !['completed', 'failed'].includes(scan.status)
  const isDone = scan.status === 'completed' || scan.status === 'failed'

  const portChartData = (scan.rawResults?.ports ?? []).map((port) => ({
    name: PORT_SERVICES[port] ?? `${port}`,
    port,
    risk: PORT_RISK[port] ?? 5,
  }))

  const ALL_TABS = [
    { id: 'subdomains', label: 'Subdomains', count: scan.rawResults?.subdomains?.length ?? 0 },
    { id: 'ports', label: 'Ports', count: scan.rawResults?.ports?.length ?? 0 },
    { id: 'tech', label: 'Tech', count: scan.rawResults?.tech?.length ?? 0 },
    { id: 'ssl', label: 'SSL', count: null },
    { id: 'headers', label: 'Headers', count: scan.headerData?.length ?? 0 },
    { id: 'cve', label: 'CVEs', count: scan.cveData?.reduce((a, e) => a + (e.cves?.length ?? 0), 0) ?? 0 },
    { id: 'dns', label: 'DNS', count: scan.dnsData?.length ?? 0 },
    { id: 'robots', label: 'Robots', count: scan.robotsData?.disallowed?.length ?? 0 },
    { id: 'endpoints', label: 'Endpoints', count: scan.rawResults?.endpoints?.length ?? 0 },
  ]

  return (
    <div className={styles.page}>
      <Navbar />
      <main className={styles.main}>
        {/* Back link */}
        <button onClick={() => router.push('/dashboard')} className={styles.backLink}>
          ← Dashboard
        </button>

        {/* Header */}
        <div className={styles.header}>
          <div>
            <h1 className={styles.domain}>{scan.domain}</h1>
            <p className={styles.meta}>Started {new Date(scan.createdAt).toLocaleString()}</p>
          </div>
          <div className={styles.headerRight}>
            <div className={styles.headerBadges}>
              {scan.riskRating && <RiskBadge risk={scan.riskRating} large />}
              <span
                className={styles.statusChip}
                style={{ color: STATUS_COLORS[scan.status], borderColor: STATUS_COLORS[scan.status] }}
              >
                {scan.status.toUpperCase()}
              </span>
            </div>
            <div className={styles.headerActions}>
              {isDone && (
                <button
                  className={styles.rescanBtn}
                  onClick={handleRescan}
                  disabled={rescanning}
                  id="rescan-btn"
                >
                  {rescanning ? <span className={styles.btnSpinner} /> : '↺'} Rescan
                </button>
              )}
              <button
                className={`${styles.shareBtn} ${scan.isPublic ? styles.shareBtnActive : ''}`}
                onClick={handleShare}
                disabled={sharing}
                id="share-btn"
                title={scan.isPublic ? 'Click to make private' : 'Click to share publicly'}
              >
                {sharing ? <span className={styles.btnSpinner} /> : scan.isPublic ? '🔓 Public' : '🔗 Share'}
              </button>
              {scan.status === 'completed' && (
                <button
                  className={styles.pdfBtn}
                  onClick={handleExportPDF}
                  disabled={exporting}
                  id="export-pdf-btn"
                >
                  {exporting ? <span className={styles.btnSpinner} /> : '📄 Export PDF'}
                </button>
              )}
            </div>
          </div>
        </div>

        {shareMsg && <div className={styles.shareToast}>{shareMsg}</div>}

        {/* Progress Bar */}
        {isRunning && (
          <div className={styles.progressCard}>
            <div className={styles.progressMeta}>
              <span className={styles.progressLabel}>Running reconnaissance…</span>
              <span className={styles.progressPct}>{progress}%</span>
            </div>
            <div className={styles.progressTrack}>
              <div className={styles.progressFill} style={{ width: `${progress}%` }} />
            </div>
            <div className={styles.stepRow}>
              {RECON_STEPS.map((step) => {
                const stepProgress = {
                  subdomains: 10, ports: 20, tech: 30, ssl: 40,
                  headers: 50, robots: 60, dns: 70, cve: 80,
                  endpoints: 85, analyzing: 90,
                }[step] ?? 0
                const done = progress > stepProgress
                const active = scan.status === step
                return (
                  <span
                    key={step}
                    className={`${styles.step} ${done ? styles.stepDone : ''} ${active ? styles.stepActive : ''}`}
                  >
                    {done ? '✓ ' : active ? '▶ ' : '○ '}
                    {step}
                  </span>
                )
              })}
            </div>
          </div>
        )}

        {scan.status === 'failed' && (
          <div className={styles.failBanner}>
            ⚠ Scan failed. Use the Rescan button to try again.
          </div>
        )}

        {/* Main content grid */}
        <div className={styles.contentGrid}>
          {/* Results card */}
          <div className={styles.resultsCard}>
            <div className={styles.tabBar}>
              {ALL_TABS.map(({ id, label, count }) => (
                <button
                  key={id}
                  className={`${styles.tabBtn} ${activeTab === id ? styles.tabBtnActive : ''}`}
                  onClick={() => setActiveTab(id)}
                >
                  <span>{label}</span>
                  {count !== null && count > 0 && (
                    <span className={styles.tabCount}>{count}</span>
                  )}
                </button>
              ))}
            </div>

            <div className={styles.tabPanel}>
              {/* Subdomains */}
              {activeTab === 'subdomains' && (
                <div>
                  {!scan.rawResults?.subdomains ? (
                    <WaitingState label="Running subdomain enumeration…" isRunning={isRunning} />
                  ) : scan.rawResults.subdomains.length === 0 ? (
                    <EmptyState label="No subdomains found" />
                  ) : (
                    <ul className={styles.dataList}>
                      {scan.rawResults.subdomains.map((sub, i) => (
                        <li key={i} className={styles.dataItem}>
                          <span className={styles.dot} />
                          <code className={styles.codeVal}>{sub}</code>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}

              {/* Ports */}
              {activeTab === 'ports' && (
                <div>
                  {!scan.rawResults?.ports ? (
                    <WaitingState label="Running port scan…" isRunning={isRunning} />
                  ) : (
                    <>
                      <ul className={styles.portList}>
                        {scan.rawResults.ports.map((port, i) => {
                          const risk = PORT_RISK[port] ?? 5
                          const riskClass = risk >= 8 ? styles.riskHigh : risk >= 6 ? styles.riskMed : styles.riskLow
                          return (
                            <li key={i} className={styles.portItem}>
                              <code className={styles.portNum}>{port}</code>
                              <span className={styles.portSvc}>{PORT_SERVICES[port] ?? 'Unknown'}</span>
                              <span className={`${styles.portRisk} ${riskClass}`}>Risk {risk}/10</span>
                            </li>
                          )
                        })}
                      </ul>
                      {portChartData.length > 0 && (
                        <div className={styles.chartBox}>
                          <p className={styles.chartTitle}>Port Risk Analysis</p>
                          <ResponsiveContainer width="100%" height={180}>
                            <BarChart data={portChartData} margin={{ top: 4, right: 8, left: -20, bottom: 0 }}>
                              <CartesianGrid strokeDasharray="3 3" stroke="#1e1e2e" vertical={false} />
                              <XAxis dataKey="name" stroke="#64748b" tick={{ fontSize: 11, fill: '#64748b' }} axisLine={false} tickLine={false} />
                              <YAxis domain={[0, 10]} stroke="#64748b" tick={{ fontSize: 11, fill: '#64748b' }} axisLine={false} tickLine={false} />
                              <Tooltip
                                cursor={{ fill: 'rgba(99,102,241,0.08)' }}
                                contentStyle={{ background: '#12121a', border: '1px solid #1e1e2e', borderRadius: '8px', color: '#e2e8f0', fontSize: '12px' }}
                                labelStyle={{ color: '#a5b4fc' }}
                              />
                              <Bar dataKey="risk" fill="#6366f1" radius={[4, 4, 0, 0]} maxBarSize={40} />
                            </BarChart>
                          </ResponsiveContainer>
                        </div>
                      )}
                    </>
                  )}
                </div>
              )}

              {/* Tech */}
              {activeTab === 'tech' && (
                <div>
                  {!scan.rawResults?.tech ? (
                    <WaitingState label="Detecting technology stack…" isRunning={isRunning} />
                  ) : scan.rawResults.tech.length === 0 ? (
                    <EmptyState label="No technologies detected" />
                  ) : (
                    <div className={styles.techGrid}>
                      {scan.rawResults.tech.map((t, i) => (
                        <div key={i} className={styles.techPill}>{t}</div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* SSL */}
              {activeTab === 'ssl' && (
                <div>
                  {!scan.sslData || Object.keys(scan.sslData).length === 0 ? (
                    <WaitingState label="Analyzing SSL certificate…" isRunning={isRunning} />
                  ) : (
                    <div className={styles.sslCard}>
                      <div className={styles.sslBadgeRow}>
                        {scan.sslData.isExpired ? (
                          <span className={styles.sslBadgeExpired}>⚠ EXPIRED</span>
                        ) : scan.sslData.expiringSoon ? (
                          <span className={styles.sslBadgeWarn}>⚡ EXPIRING SOON</span>
                        ) : (
                          <span className={styles.sslBadgeOk}>✓ VALID</span>
                        )}
                        {!scan.sslData.isExpired && (
                          <span className={styles.sslDaysLeft}>
                            {scan.sslData.daysLeft} days remaining
                          </span>
                        )}
                      </div>
                      <dl className={styles.sslDl}>
                        <div className={styles.sslRow}>
                          <dt>Issuer</dt>
                          <dd>{scan.sslData.issuer}</dd>
                        </div>
                        <div className={styles.sslRow}>
                          <dt>Issued</dt>
                          <dd>{new Date(scan.sslData.issuedDate).toLocaleDateString()}</dd>
                        </div>
                        <div className={styles.sslRow}>
                          <dt>Expires</dt>
                          <dd style={{ color: scan.sslData.isExpired ? 'var(--danger)' : scan.sslData.expiringSoon ? 'var(--warning)' : 'var(--success)' }}>
                            {new Date(scan.sslData.expiryDate).toLocaleDateString()}
                          </dd>
                        </div>
                      </dl>
                    </div>
                  )}
                </div>
              )}

              {/* Security Headers */}
              {activeTab === 'headers' && (
                <div>
                  {!scan.headerData || scan.headerData.length === 0 ? (
                    <WaitingState label="Checking security headers…" isRunning={isRunning} />
                  ) : (
                    <div className={styles.headersTable}>
                      {scan.headerData.map((h, i) => (
                        <div key={i} className={`${styles.headerRow} ${!h.present ? styles.headerRowMissing : ''}`}>
                          <div className={styles.headerName}>
                            <code>{h.header}</code>
                          </div>
                          <div className={styles.headerStatus}>
                            {h.present ? (
                              <span className={styles.headerPresent}>✓ Present</span>
                            ) : (
                              <span className={styles.headerMissing}>✗ Missing</span>
                            )}
                          </div>
                          <div className={styles.headerRisk}>
                            <span className={
                              h.risk === 'High' ? styles.riskHigh :
                              h.risk === 'Medium' ? styles.riskMed : styles.riskLow
                            } style={{ padding: '2px 8px', borderRadius: '20px', fontSize: '0.7rem', fontWeight: 600 }}>
                              {h.risk}
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* CVEs */}
              {activeTab === 'cve' && (
                <div>
                  {!scan.cveData || scan.cveData.length === 0 ? (
                    isRunning ? (
                      <WaitingState label="Looking up CVEs…" isRunning={isRunning} />
                    ) : (
                      <EmptyState label="No CVE data available" />
                    )
                  ) : (
                    <div className={styles.cveList}>
                      {scan.cveData.map((entry, i) => (
                        <div key={i} className={styles.cveTechBlock}>
                          <div className={styles.cveTechTitle}>{entry.tech}</div>
                          {entry.cves.length === 0 ? (
                            <p className={styles.cveNone}>No CVEs found</p>
                          ) : (
                            entry.cves.map((cve, j) => (
                              <div key={j} className={styles.cveItem}>
                                <div className={styles.cveHeader}>
                                  <code className={styles.cveId}>{cve.id}</code>
                                  {cve.cvss !== null && cve.cvss !== undefined && (
                                    <span
                                      className={styles.cveScore}
                                      style={{ background: cvssColor(cve.cvss) + '22', color: cvssColor(cve.cvss), border: `1px solid ${cvssColor(cve.cvss)}44` }}
                                    >
                                      CVSS {cve.cvss}
                                    </span>
                                  )}
                                  {cve.published && (
                                    <span className={styles.cveDate}>{new Date(cve.published).toLocaleDateString()}</span>
                                  )}
                                </div>
                                <p className={styles.cveSummary}>{cve.summary}</p>
                              </div>
                            ))
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* DNS */}
              {activeTab === 'dns' && (
                <div>
                  {!scan.dnsData || scan.dnsData.length === 0 ? (
                    isRunning ? (
                      <WaitingState label="Fetching DNS records…" isRunning={isRunning} />
                    ) : (
                      <EmptyState label="No DNS records found" />
                    )
                  ) : (
                    <div className={styles.dnsTable}>
                      {scan.dnsData.map((record, i) => (
                        <div key={i} className={styles.dnsRow}>
                          <span className={styles.dnsType}>{record.type}</span>
                          <code className={styles.dnsValue}>{record.value}</code>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {/* Robots.txt */}
              {activeTab === 'robots' && (
                <div>
                  {!scan.robotsData || (
                    !scan.robotsData.disallowed?.length &&
                    !scan.robotsData.sitemaps?.length &&
                    !scan.robotsData.sitemapUrls?.length
                  ) ? (
                    isRunning ? (
                      <WaitingState label="Parsing robots.txt…" isRunning={isRunning} />
                    ) : (
                      <EmptyState label="No robots.txt data found" />
                    )
                  ) : (
                    <div className={styles.robotsContent}>
                      {scan.robotsData.disallowed?.length > 0 && (
                        <div className={styles.robotsSection}>
                          <h3 className={styles.robotsSectionTitle}>
                            🚫 Disallowed Paths <span className={styles.tabCount}>{scan.robotsData.disallowed.length}</span>
                          </h3>
                          <ul className={styles.dataList}>
                            {scan.robotsData.disallowed.map((path, i) => (
                              <li key={i} className={styles.dataItem}>
                                <span className={styles.dot} style={{ background: 'var(--danger)' }} />
                                <code className={styles.codeVal}>{path}</code>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {scan.robotsData.sitemaps?.length > 0 && (
                        <div className={styles.robotsSection}>
                          <h3 className={styles.robotsSectionTitle}>🗺 Sitemaps</h3>
                          <ul className={styles.dataList}>
                            {scan.robotsData.sitemaps.map((s, i) => (
                              <li key={i} className={styles.dataItem}>
                                <span className={styles.dot} />
                                <code className={styles.codeVal}>{s}</code>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {scan.robotsData.sitemapUrls?.length > 0 && (
                        <div className={styles.robotsSection}>
                          <h3 className={styles.robotsSectionTitle}>🔗 Sitemap URLs <span className={styles.tabCount}>{scan.robotsData.sitemapUrls.length}</span></h3>
                          <ul className={styles.dataList}>
                            {scan.robotsData.sitemapUrls.map((u, i) => (
                              <li key={i} className={styles.dataItem}>
                                <span className={styles.dot} />
                                <code className={styles.codeVal}>{u}</code>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              {/* Endpoints */}
              {activeTab === 'endpoints' && (
                <div>
                  {!scan.rawResults?.endpoints ? (
                    <WaitingState label="Discovering endpoints…" isRunning={isRunning} />
                  ) : scan.rawResults.endpoints.length === 0 ? (
                    <EmptyState label="No endpoints found" />
                  ) : (
                    <ul className={styles.dataList}>
                      {scan.rawResults.endpoints.map((ep, i) => (
                        <li key={i} className={styles.dataItem}>
                          <span className={styles.methodBadge}>GET</span>
                          <code className={styles.codeVal}>{ep}</code>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* AI Analysis Column */}
          <div className={styles.aiColumn}>
            {scan.status === 'analyzing' && !parsedSummary && (
              <div className={styles.analyzingCard}>
                <LoadingSpinner />
                <p className={styles.analyzingText}>Gemini is analyzing the recon data…</p>
              </div>
            )}

            {parsedSummary && (
              <div
                className={styles.aiCard}
                style={{
                  borderLeftColor:
                    scan.riskRating === 'Critical' ? 'var(--critical)' :
                    scan.riskRating === 'High' ? 'var(--danger)' :
                    scan.riskRating === 'Medium' ? 'var(--warning)' : 'var(--success)',
                }}
              >
                <div className={styles.aiHeader}>
                  <h2 className={styles.aiTitle}>AI Analysis</h2>
                  {scan.riskRating && <RiskBadge risk={scan.riskRating} large />}
                </div>
                <p className={styles.aiSummary}>{parsedSummary.summary}</p>

                {parsedSummary.attackVectors.length > 0 && (
                  <div className={styles.aiSection}>
                    <h3 className={styles.aiSectionHeading}>Top Attack Vectors</h3>
                    <ol className={styles.aiOl}>
                      {parsedSummary.attackVectors.map((v, i) => <li key={i}>{v}</li>)}
                    </ol>
                  </div>
                )}

                {parsedSummary.notableFindings.length > 0 && (
                  <div className={styles.aiSection}>
                    <h3 className={styles.aiSectionHeading}>Notable Findings</h3>
                    <ul className={styles.aiUl}>
                      {parsedSummary.notableFindings.map((f, i) => <li key={i}>{f}</li>)}
                    </ul>
                  </div>
                )}

                {parsedSummary.nextSteps.length > 0 && (
                  <div className={styles.aiSection}>
                    <h3 className={styles.aiSectionHeading}>Recommended Next Steps</h3>
                    <ul className={styles.aiUl}>
                      {parsedSummary.nextSteps.map((s, i) => <li key={i}>{s}</li>)}
                    </ul>
                  </div>
                )}
              </div>
            )}

            {!isRunning && !parsedSummary && scan.status !== 'failed' && (
              <div className={styles.noAiCard}>
                <p>AI analysis not available for this scan.</p>
              </div>
            )}
          </div>
        </div>
      </main>
    </div>
  )
}

function WaitingState({ label, isRunning }) {
  return (
    <div className={styles.waitingState}>
      {isRunning && <div className={styles.waitSpinner} />}
      <span>{label}</span>
    </div>
  )
}

function EmptyState({ label }) {
  return <p className={styles.emptyState}>{label}</p>
}
