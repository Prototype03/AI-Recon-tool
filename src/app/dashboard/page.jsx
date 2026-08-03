'use client'

import { useState, useEffect, useCallback, useMemo } from 'react'
import { useSession } from 'next-auth/react'
import { useRouter } from 'next/navigation'
import Navbar from '@/components/Navbar'
import ScanCard from '@/components/ScanCard'
import LoadingSpinner from '@/components/LoadingSpinner'
import styles from './page.module.css'

const FILTER_TABS = [
  { id: 'all', label: 'All' },
  { id: 'completed', label: 'Done' },
  { id: 'running', label: 'Running' },
  { id: 'failed', label: 'Failed' },
]

const SORT_OPTIONS = [
  { id: 'latest', label: 'Latest' },
  { id: 'oldest', label: 'Oldest' },
  { id: 'critical', label: 'Critical First' },
]

const RISK_ORDER = { Critical: 0, High: 1, Medium: 2, Low: 3, null: 4, undefined: 4 }

export default function Dashboard() {
  const { data: session, status } = useSession()
  const router = useRouter()

  const [scans, setScans] = useState([])
  const [domain, setDomain] = useState('')
  const [creating, setCreating] = useState(false)
  const [loadingScans, setLoadingScans] = useState(true)
  const [scanError, setScanError] = useState('')
  const [formError, setFormError] = useState('')

  // Filter/search/sort state
  const [search, setSearch] = useState('')
  const [filterTab, setFilterTab] = useState('all')
  const [sortBy, setSortBy] = useState('latest')

  useEffect(() => {
    if (status === 'unauthenticated') router.replace('/')
  }, [status, router])

  const fetchScans = useCallback(async () => {
    try {
      const res = await fetch('/api/scans')
      if (!res.ok) throw new Error('Failed to fetch')
      const data = await res.json()
      setScans(data)
      setScanError('')
    } catch {
      setScanError('Failed to load scans. Retrying…')
    } finally {
      setLoadingScans(false)
    }
  }, [])

  useEffect(() => {
    if (status !== 'authenticated') return
    fetchScans()
    const interval = setInterval(fetchScans, 5000)
    return () => clearInterval(interval)
  }, [status, fetchScans])

  const handleNewScan = async (e) => {
    e.preventDefault()
    const trimmed = domain.trim()
    if (!trimmed) return

    setFormError('')
    setCreating(true)

    try {
      const res = await fetch('/api/scans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: trimmed }),
      })

      const data = await res.json()
      if (!res.ok) { setFormError(data.error || 'Failed to start scan'); return }
      setDomain('')
      router.push(`/scan/${data._id}`)
    } catch {
      setFormError('Network error. Please try again.')
    } finally {
      setCreating(false)
    }
  }

  // Derived stats
  const activeScans = scans.filter((s) => !['completed', 'failed'].includes(s.status))
  const doneScans = scans.filter((s) => s.status === 'completed')
  const failedScans = scans.filter((s) => s.status === 'failed')

  // Filtered + sorted list
  const displayedScans = useMemo(() => {
    let list = [...scans]

    // Search
    if (search.trim()) {
      const q = search.trim().toLowerCase()
      list = list.filter((s) => s.domain.toLowerCase().includes(q))
    }

    // Filter tab
    if (filterTab === 'completed') {
      list = list.filter((s) => s.status === 'completed')
    } else if (filterTab === 'running') {
      list = list.filter((s) => !['completed', 'failed'].includes(s.status))
    } else if (filterTab === 'failed') {
      list = list.filter((s) => s.status === 'failed')
    }

    // Sort
    if (sortBy === 'latest') {
      list.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt))
    } else if (sortBy === 'oldest') {
      list.sort((a, b) => new Date(a.createdAt) - new Date(b.createdAt))
    } else if (sortBy === 'critical') {
      list.sort((a, b) => (RISK_ORDER[a.riskRating] ?? 4) - (RISK_ORDER[b.riskRating] ?? 4))
    }

    return list
  }, [scans, search, filterTab, sortBy])

  if (status === 'loading') {
    return (
      <div className={styles.page}>
        <div className={styles.centerSpinner}><LoadingSpinner size="large" /></div>
      </div>
    )
  }

  if (status === 'unauthenticated') return null

  return (
    <div className={styles.page}>
      <Navbar />
      <main className={styles.main}>
        {/* Page Header */}
        <div className={styles.pageHeader}>
          <div>
            <h1 className={styles.title}>Recon Dashboard</h1>
            <p className={styles.subtitle}>Automated reconnaissance powered by Gemini AI</p>
          </div>
          <div className={styles.statsRow}>
            <div className={styles.statPill}>
              <span className={styles.statNum}>{scans.length}</span>
              <span className={styles.statLabel}>Total</span>
            </div>
            <div className={styles.statPill}>
              <span className={styles.statNum} style={{ color: 'var(--accent)' }}>{activeScans.length}</span>
              <span className={styles.statLabel}>Active</span>
            </div>
            <div className={styles.statPill}>
              <span className={styles.statNum} style={{ color: 'var(--success)' }}>{doneScans.length}</span>
              <span className={styles.statLabel}>Done</span>
            </div>
            <div className={styles.statPill}>
              <span className={styles.statNum} style={{ color: 'var(--danger)' }}>{failedScans.length}</span>
              <span className={styles.statLabel}>Failed</span>
            </div>
          </div>
        </div>

        {/* New Scan Form */}
        <div className={styles.formCard}>
          <h2 className={styles.formTitle}>
            <span className={styles.formIcon}>⚡</span> New Scan
          </h2>
          <form onSubmit={handleNewScan}>
            <div className={styles.inputRow}>
              <input
                type="text"
                className={styles.domainInput}
                placeholder="Target domain — e.g. example.com"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                disabled={creating}
                autoComplete="off"
                spellCheck={false}
                id="domain-input"
              />
              <button
                type="submit"
                className={styles.scanBtn}
                disabled={creating || !domain.trim()}
                id="start-scan-btn"
              >
                {creating ? <span className={styles.btnSpinner} /> : 'Start Scan'}
              </button>
            </div>
            {formError && (
              <p className={styles.formError}><span>⚠</span> {formError}</p>
            )}
          </form>
        </div>

        {/* Scan List Section */}
        <div className={styles.scanListSection}>
          <div className={styles.scanListHeader}>
            <h2 className={styles.sectionTitle}>
              Scan History
              <span className={styles.scanCount}>{displayedScans.length} of {scans.length}</span>
            </h2>

            {/* Controls */}
            <div className={styles.controls}>
              {/* Search */}
              <div className={styles.searchWrap}>
                <span className={styles.searchIcon}>🔍</span>
                <input
                  type="text"
                  className={styles.searchInput}
                  placeholder="Filter by domain…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  id="domain-search"
                />
                {search && (
                  <button className={styles.searchClear} onClick={() => setSearch('')}>✕</button>
                )}
              </div>

              {/* Sort */}
              <select
                className={styles.sortSelect}
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value)}
                id="sort-select"
              >
                {SORT_OPTIONS.map((opt) => (
                  <option key={opt.id} value={opt.id}>{opt.label}</option>
                ))}
              </select>
            </div>
          </div>

          {/* Filter Tabs */}
          <div className={styles.filterTabs}>
            {FILTER_TABS.map((tab) => {
              const count =
                tab.id === 'all' ? scans.length :
                tab.id === 'completed' ? doneScans.length :
                tab.id === 'running' ? activeScans.length :
                failedScans.length
              return (
                <button
                  key={tab.id}
                  className={`${styles.filterTab} ${filterTab === tab.id ? styles.filterTabActive : ''}`}
                  onClick={() => setFilterTab(tab.id)}
                  id={`filter-${tab.id}`}
                >
                  {tab.label}
                  <span className={styles.filterCount}>{count}</span>
                </button>
              )
            })}
          </div>

          {loadingScans ? (
            <div className={styles.centerSpinner}><LoadingSpinner /></div>
          ) : scanError ? (
            <div className={styles.errorBanner}><span>⚠</span> {scanError}</div>
          ) : scans.length === 0 ? (
            <div className={styles.emptyState}>
              <div className={styles.emptyIcon}>🔍</div>
              <p className={styles.emptyTitle}>No scans yet</p>
              <p className={styles.emptyDesc}>Enter a domain above to kick off your first recon scan.</p>
            </div>
          ) : displayedScans.length === 0 ? (
            <div className={styles.emptyState}>
              <div className={styles.emptyIcon}>🔎</div>
              <p className={styles.emptyTitle}>No matches</p>
              <p className={styles.emptyDesc}>Try adjusting your search or filter.</p>
            </div>
          ) : (
            <div className={styles.scanList}>
              {displayedScans.map((scan) => (
                <ScanCard key={scan._id} scan={scan} />
              ))}
            </div>
          )}
        </div>
      </main>
    </div>
  )
}
