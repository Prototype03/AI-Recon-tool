'use client'

import { useSession, signOut } from 'next-auth/react'
import Link from 'next/link'
import ThemeToggle from './ThemeToggle'
import styles from './Navbar.module.css'

export default function Navbar() {
  const { data: session } = useSession()

  return (
    <nav className={styles.navbar}>
      <div className={styles.inner}>
        <Link href="/dashboard" className={styles.logo}>
          <span className={styles.logoHex}>⬡</span>
          <span className={styles.logoText}>ReconAI</span>
        </Link>

        <div className={styles.right}>
          {session?.user?.email && (
            <span className={styles.email} title={session.user.email}>
              {session.user.email}
            </span>
          )}
          <ThemeToggle />
          <button
            className={styles.signOutBtn}
            onClick={() => signOut({ callbackUrl: '/' })}
          >
            Sign Out
          </button>
        </div>
      </div>
    </nav>
  )
}
