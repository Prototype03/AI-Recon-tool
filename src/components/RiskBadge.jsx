import styles from './RiskBadge.module.css'

const RISK_CLASS = {
  Low: 'low',
  Medium: 'medium',
  High: 'high',
  Critical: 'critical',
}

export default function RiskBadge({ risk, large = false }) {
  const cls = RISK_CLASS[risk] ?? 'low'
  return (
    <span className={`${styles.badge} ${styles[cls]} ${large ? styles.large : ''}`}>
      {risk}
    </span>
  )
}
