'use client'

import { useState, useEffect } from 'react'
import { useParams } from 'next/navigation'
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

function cvssColor(score) {
  if (score === null || score === undefined) return '#64748b'
  if (score >= 10) return '#dc2626'
  if (score >= 7) return '#f97316'
  if (score >= 4) return '#f59e0b'
  return '#22c55e'
}

function parseAISummary(text) {
  if (!text) return null
  const summaryMatch = text.match(/SUMMARY:\s*([\s\S]+?)(?=TOP_ATTACK_VECTORS:|$)/i)
  const attackMatch = text.match(/TOP_ATTACK_VECTORS:\s*([\s\S]+?)(?=NOTABLE_FINDINGS:|$)/i)
  const findingsMatch = text.match(/NOTABLE_FINDINGS:\s*([\s\S]+?)(?=RECOMMENDED_NEXT_STEPS:|$)/i)
  const nextStepsMatch = text.match(/RECOMMENDED_NEXT_STEPS:\s*([\s\S]+?)$/i)
  return {
    summary: summaryMatch?.[1]?.trim() ?? text,
    attackVectors: attackMatch?.[1]?.trim().split('\n').map(s => s.trim()).filter(Boolean) ?? [],
    notableFindings: findingsMatch?.[1]?.trim().split('\n').map(s => s.trim()).filter(Boolean) ?? [],
    nextSteps: nextStepsMatch?.[1]?.trim().split('\n').map(s => s.trim()).filter(Boolean) ?? [],
  }
}

const RISK_COLORS = {
  Low: '#22c55e', Medium: '#f59e0b', High: '#ef4444', Critical: '#dc2626',
}

export default function PublicScanPage() {
  const params = useParams()
  const [scan, setScan] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [activeTab, setActiveTab] = useState('subdomains')

  useEffect(() => {
    fetch(`/api/public/scan/${params.id}`)
      .then(async (res) => {
        if (!res.ok) throw new Error(res.status === 404 ? 'Scan not found or not public.' : 'Failed to load scan.')
        return res.json()
      })
      .then((data) => setScan(data))
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false))
  }, [params.id])

  if (loading) {
    return (
      <div className={styles.page}>
        <div className={styles.centerWrap}>
          <div className={styles.spinner} />
          <p className={styles.loadingText}>Loading report…</p>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className={styles.page}>
        <div className={styles.centerWrap}>
          <div className={styles.errorIcon}>🔒</div>
          <h1 className={styles.errorTitle}>Report Not Available</h1>
          <p className={styles.errorText}>{error}</p>
        </div>
      </div>
    )
  }

  if (!scan) return null

  const parsedSummary = scan.aiSummary ? parseAISummary(scan.aiSummary) : null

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
      {/* Header */}
      <header className={styles.header}>
        <div className={styles.headerContent}>
          <div className={styles.brandRow}>
            <span className={styles.brand}>🔍 ReconTool</span>
            <span className={styles.publicBadge}>Public Report</span>
          </div>
          <div className={styles.domainRow}>
            <h1 className={styles.domain}>{scan.domain}</h1>
            {scan.riskRating && (
              <span
                className={styles.riskChip}
                style={{
                  background: RISK_COLORS[scan.riskRating] + '18',
                  color: RISK_COLORS[scan.riskRating],
                  borderColor: RISK_COLORS[scan.riskRating] + '44',
                }}
              >
                {scan.riskRating} Risk
              </span>
            )}
          </div>
          <p className={styles.meta}>Scanned on {new Date(scan.createdAt).toLocaleString()}</p>
        </div>
      </header>

      <main className={styles.main}>
        {/* AI Summary */}
        {parsedSummary && (
          <div
            className={styles.aiCard}
            style={{ borderLeftColor: RISK_COLORS[scan.riskRating] ?? 'var(--accent)' }}
          >
            <h2 className={styles.aiTitle}>🤖 AI Analysis Summary</h2>
            <p className={styles.aiSummary}>{parsedSummary.summary}</p>
            {parsedSummary.attackVectors.length > 0 && (
              <div className={styles.aiSection}>
                <h3 className={styles.aiSectionTitle}>Top Attack Vectors</h3>
                <ol className={styles.aiList}>
                  {parsedSummary.attackVectors.map((v, i) => <li key={i}>{v}</li>)}
                </ol>
              </div>
            )}
            {parsedSummary.notableFindings.length > 0 && (
              <div className={styles.aiSection}>
                <h3 className={styles.aiSectionTitle}>Notable Findings</h3>
                <ul className={styles.aiList}>
                  {parsedSummary.notableFindings.map((f, i) => <li key={i}>{f}</li>)}
                </ul>
              </div>
            )}
            {parsedSummary.nextSteps.length > 0 && (
              <div className={styles.aiSection}>
                <h3 className={styles.aiSectionTitle}>Recommended Next Steps</h3>
                <ul className={styles.aiList}>
                  {parsedSummary.nextSteps.map((s, i) => <li key={i}>{s}</li>)}
                </ul>
              </div>
            )}
          </div>
        )}

        {/* Results Card */}
        <div className={styles.resultsCard}>
          <div className={styles.tabBar}>
            {ALL_TABS.map(({ id, label, count }) => (
              <button
                key={id}
                className={`${styles.tabBtn} ${activeTab === id ? styles.tabBtnActive : ''}`}
                onClick={() => setActiveTab(id)}
              >
                {label}
                {count !== null && count > 0 && <span className={styles.tabCount}>{count}</span>}
              </button>
            ))}
          </div>

          <div className={styles.tabPanel}>
            {/* Subdomains */}
            {activeTab === 'subdomains' && (
              <TabContent items={scan.rawResults?.subdomains} emptyLabel="No subdomains found"
                renderItem={(s, i) => (
                  <li key={i} className={styles.dataItem}>
                    <span className={styles.dot} />
                    <code className={styles.codeVal}>{s}</code>
                  </li>
                )}
              />
            )}

            {/* Ports */}
            {activeTab === 'ports' && (
              scan.rawResults?.ports?.length > 0 ? (
                <ul className={styles.portList}>
                  {scan.rawResults.ports.map((port, i) => {
                    const risk = PORT_RISK[port] ?? 5
                    const cls = risk >= 8 ? styles.riskHigh : risk >= 6 ? styles.riskMed : styles.riskLow
                    return (
                      <li key={i} className={styles.portItem}>
                        <code className={styles.portNum}>{port}</code>
                        <span className={styles.portSvc}>{PORT_SERVICES[port] ?? 'Unknown'}</span>
                        <span className={`${styles.portRisk} ${cls}`}>Risk {risk}/10</span>
                      </li>
                    )
                  })}
                </ul>
              ) : <p className={styles.emptyState}>No port data</p>
            )}

            {/* Tech */}
            {activeTab === 'tech' && (
              scan.rawResults?.tech?.length > 0 ? (
                <div className={styles.techGrid}>
                  {scan.rawResults.tech.map((t, i) => <div key={i} className={styles.techPill}>{t}</div>)}
                </div>
              ) : <p className={styles.emptyState}>No tech detected</p>
            )}

            {/* SSL */}
            {activeTab === 'ssl' && (
              scan.sslData && Object.keys(scan.sslData).length > 0 ? (
                <div className={styles.sslCard}>
                  <div className={styles.sslBadgeRow}>
                    {scan.sslData.isExpired ? (
                      <span className={styles.sslExpired}>⚠ EXPIRED</span>
                    ) : scan.sslData.expiringSoon ? (
                      <span className={styles.sslWarn}>⚡ EXPIRING SOON</span>
                    ) : (
                      <span className={styles.sslOk}>✓ VALID</span>
                    )}
                    {!scan.sslData.isExpired && (
                      <span className={styles.sslDays}>{scan.sslData.daysLeft} days remaining</span>
                    )}
                  </div>
                  <dl className={styles.sslDl}>
                    {[
                      { label: 'Issuer', value: scan.sslData.issuer },
                      { label: 'Issued', value: new Date(scan.sslData.issuedDate).toLocaleDateString() },
                      { label: 'Expires', value: new Date(scan.sslData.expiryDate).toLocaleDateString() },
                    ].map(({ label, value }) => (
                      <div key={label} className={styles.sslRow}>
                        <dt>{label}</dt>
                        <dd>{value}</dd>
                      </div>
                    ))}
                  </dl>
                </div>
              ) : <p className={styles.emptyState}>No SSL data available</p>
            )}

            {/* Headers */}
            {activeTab === 'headers' && (
              scan.headerData?.length > 0 ? (
                <div className={styles.headersTable}>
                  {scan.headerData.map((h, i) => (
                    <div key={i} className={`${styles.headerRow} ${!h.present ? styles.headerRowMissing : ''}`}>
                      <code className={styles.headerName}>{h.header}</code>
                      <span>{h.present ? <span className={styles.headerPresent}>✓ Present</span> : <span className={styles.headerMissing}>✗ Missing</span>}</span>
                      <span className={h.risk === 'High' ? styles.riskHigh : h.risk === 'Medium' ? styles.riskMed : styles.riskLow}
                        style={{ padding: '2px 8px', borderRadius: '20px', fontSize: '0.7rem', fontWeight: 600 }}>
                        {h.risk}
                      </span>
                    </div>
                  ))}
                </div>
              ) : <p className={styles.emptyState}>No header data available</p>
            )}

            {/* CVEs */}
            {activeTab === 'cve' && (
              scan.cveData?.length > 0 ? (
                <div className={styles.cveList}>
                  {scan.cveData.map((entry, i) => (
                    <div key={i} className={styles.cveTechBlock}>
                      <div className={styles.cveTechTitle}>{entry.tech}</div>
                      {entry.cves.map((cve, j) => (
                        <div key={j} className={styles.cveItem}>
                          <div className={styles.cveHeader}>
                            <code className={styles.cveId}>{cve.id}</code>
                            {cve.cvss !== null && cve.cvss !== undefined && (
                              <span className={styles.cveScore}
                                style={{ background: cvssColor(cve.cvss) + '22', color: cvssColor(cve.cvss), border: `1px solid ${cvssColor(cve.cvss)}44` }}>
                                CVSS {cve.cvss}
                              </span>
                            )}
                          </div>
                          <p className={styles.cveSummary}>{cve.summary}</p>
                        </div>
                      ))}
                    </div>
                  ))}
                </div>
              ) : <p className={styles.emptyState}>No CVE data available</p>
            )}

            {/* DNS */}
            {activeTab === 'dns' && (
              scan.dnsData?.length > 0 ? (
                <div className={styles.dnsTable}>
                  {scan.dnsData.map((r, i) => (
                    <div key={i} className={styles.dnsRow}>
                      <span className={styles.dnsType}>{r.type}</span>
                      <code className={styles.dnsValue}>{r.value}</code>
                    </div>
                  ))}
                </div>
              ) : <p className={styles.emptyState}>No DNS records available</p>
            )}

            {/* Robots */}
            {activeTab === 'robots' && (
              scan.robotsData?.disallowed?.length > 0 || scan.robotsData?.sitemaps?.length > 0 ? (
                <div className={styles.robotsContent}>
                  {scan.robotsData.disallowed?.length > 0 && (
                    <>
                      <h3 className={styles.robotsTitle}>🚫 Disallowed Paths</h3>
                      <ul className={styles.dataList}>
                        {scan.robotsData.disallowed.map((p, i) => (
                          <li key={i} className={styles.dataItem}>
                            <span className={styles.dot} style={{ background: 'var(--danger)' }} />
                            <code className={styles.codeVal}>{p}</code>
                          </li>
                        ))}
                      </ul>
                    </>
                  )}
                  {scan.robotsData.sitemaps?.length > 0 && (
                    <>
                      <h3 className={styles.robotsTitle}>🗺 Sitemaps</h3>
                      <ul className={styles.dataList}>
                        {scan.robotsData.sitemaps.map((s, i) => (
                          <li key={i} className={styles.dataItem}>
                            <span className={styles.dot} />
                            <code className={styles.codeVal}>{s}</code>
                          </li>
                        ))}
                      </ul>
                    </>
                  )}
                </div>
              ) : <p className={styles.emptyState}>No robots.txt data available</p>
            )}

            {/* Endpoints */}
            {activeTab === 'endpoints' && (
              <TabContent items={scan.rawResults?.endpoints} emptyLabel="No endpoints found"
                renderItem={(ep, i) => (
                  <li key={i} className={styles.dataItem}>
                    <span className={styles.methodBadge}>GET</span>
                    <code className={styles.codeVal}>{ep}</code>
                  </li>
                )}
              />
            )}
          </div>
        </div>
      </main>

      {/* Footer */}
      <footer className={styles.footer}>
        <p>Generated by <strong>Recon Tool</strong> · Read-only public report</p>
      </footer>
    </div>
  )
}

function TabContent({ items, emptyLabel, renderItem }) {
  if (!items || items.length === 0) {
    return <p style={{ padding: '2rem 1rem', color: 'var(--muted)', fontSize: '0.875rem', textAlign: 'center' }}>{emptyLabel}</p>
  }
  return <ul style={{ listStyle: 'none', display: 'flex', flexDirection: 'column', gap: '0.375rem' }}>{items.map(renderItem)}</ul>
}
