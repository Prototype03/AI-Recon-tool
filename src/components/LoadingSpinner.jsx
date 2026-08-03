import styles from './LoadingSpinner.module.css'

export default function LoadingSpinner({ size = 'default' }) {
  return (
    <div
      className={`${styles.spinner} ${size === 'large' ? styles.large : ''}`}
      role="status"
      aria-label="Loading"
    />
  )
}
