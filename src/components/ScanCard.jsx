import Link from 'next/link'
import RiskBadge from './RiskBadge'
import styles from './ScanCard.module.css'

const RISK_BORDER = {
  Low: '#22c55e',
  Medium: '#f59e0b',
  High: '#ef4444',
  Critical: '#dc2626',
}

const STATUS_COLOR = {
  pending: '#64748b',
  subdomains: '#6366f1',
  ports: '#6366f1',
  tech: '#6366f1',
  endpoints: '#6366f1',
  analyzing: '#f59e0b',
  completed: '#22c55e',
  failed: '#ef4444',
}

const STATUS_LABEL = {
  pending: 'Pending',
  subdomains: 'Enumerating Subdomains',
  ports: 'Scanning Ports',
  tech: 'Detecting Tech',
  endpoints: 'Finding Endpoints',
  analyzing: 'AI Analyzing',
  completed: 'Completed',
  failed: 'Failed',
}

export default function ScanCard({ scan }) {
  const borderColor = scan.riskRating ? RISK_BORDER[scan.riskRating] : 'var(--border)'
  const statusColor = STATUS_COLOR[scan.status] ?? '#64748b'
  const isRunning = !['completed', 'failed', 'pending'].includes(scan.status)

  const subdomainCount = scan.rawResults?.subdomains?.length ?? 0
  const portCount = scan.rawResults?.ports?.length ?? 0
  const endpointCount = scan.rawResults?.endpoints?.length ?? 0

  return (
    <Link
      href={`/scan/${scan._id}`}
      className={styles.card}
      style={{ borderLeftColor: borderColor }}
    >
      <div className={styles.top}>
        <div className={styles.domainRow}>
          {isRunning && <span className={styles.liveDot} />}
          <span className={styles.domain}>{scan.domain}</span>
        </div>
        <div className={styles.badges}>
          {scan.riskRating && <RiskBadge risk={scan.riskRating} />}
          <span
            className={styles.statusBadge}
            style={{ color: statusColor, borderColor: `${statusColor}55` }}
          >
            {STATUS_LABEL[scan.status] ?? scan.status}
          </span>
        </div>
      </div>

      <div className={styles.bottom}>
        <span className={styles.date}>
          {new Date(scan.createdAt).toLocaleDateString(undefined, {
            month: 'short',
            day: 'numeric',
            year: 'numeric',
          })}{' '}
          ·{' '}
          {new Date(scan.createdAt).toLocaleTimeString(undefined, {
            hour: '2-digit',
            minute: '2-digit',
          })}
        </span>
        {(subdomainCount > 0 || portCount > 0 || endpointCount > 0) && (
          <div className={styles.stats}>
            {subdomainCount > 0 && (
              <span className={styles.stat}>{subdomainCount} subdomains</span>
            )}
            {portCount > 0 && <span className={styles.stat}>{portCount} ports</span>}
            {endpointCount > 0 && (
              <span className={styles.stat}>{endpointCount} endpoints</span>
            )}
          </div>
        )}
      </div>
    </Link>
  )
}
