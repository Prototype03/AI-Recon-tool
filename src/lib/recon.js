import connectDB from './db'
import Scan from '../models/Scan'
import { analyzeWithAI } from './ai'

// ── Helper: update status + progress ────────────────────────────────────────
async function updateStatus(scanId, status, progress, extraFields = {}) {
  await Scan.findByIdAndUpdate(scanId, {
    $set: { status, progress, ...extraFields },
  })
}

// ── 1. Subdomains via crt.sh ────────────────────────────────────────────────
async function fetchSubdomains(domain) {
  try {
    const res = await fetch(
      `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`,
      { signal: AbortSignal.timeout(30000) }
    )
    if (!res.ok) return []

    const data = await res.json()
    const subs = new Set()

    for (const entry of data) {
      const names = (entry.name_value || '').split('\n')
      for (const name of names) {
        const trimmed = name.trim().toLowerCase()
        if (trimmed && !trimmed.startsWith('*') && trimmed.includes(domain)) {
          subs.add(trimmed)
        }
      }
    }

    return [...subs]
  } catch (err) {
    console.error('[recon] crt.sh fetch failed:', err.message)
    return []
  }
}

// ── 2. Port scan via Shodan InternetDB ───────────────────────────────────────
async function resolveDomainToIP(domain) {
  try {
    const res = await fetch(
      `https://api.hackertarget.com/dnslookup/?q=${encodeURIComponent(domain)}`,
      { signal: AbortSignal.timeout(15000) }
    )
    if (!res.ok) return null

    const text = await res.text()

    if (text.startsWith('error') || text.includes('API count exceeded')) {
      console.warn('[recon] DNS lookup rate-limited:', text.slice(0, 120))
      return null
    }

    for (const line of text.split('\n')) {
      const match = line.match(/^A\s*:\s*([\d.]+)/i)
      if (match) return match[1]
    }

    return null
  } catch (err) {
    console.error('[recon] DNS resolve failed:', err.message)
    return null
  }
}

async function fetchPorts(domain) {
  try {
    const ip = await resolveDomainToIP(domain)
    if (!ip) {
      console.warn('[recon] Could not resolve IP for', domain)
      return fallbackPorts()
    }

    const res = await fetch(`https://internetdb.shodan.io/${ip}`, {
      signal: AbortSignal.timeout(15000),
    })

    if (!res.ok) {
      console.warn('[recon] Shodan InternetDB returned', res.status)
      return fallbackPorts()
    }

    const data = await res.json()

    if (!data.ports || !Array.isArray(data.ports) || data.ports.length === 0) {
      return fallbackPorts()
    }

    return data.ports
  } catch (err) {
    console.error('[recon] Shodan InternetDB fetch failed:', err.message)
    return fallbackPorts()
  }
}

function fallbackPorts() {
  return [80, 443, 22, 21, 8080]
}

// ── 3. Tech stack detection ──────────────────────────────────────────────────
async function detectTech(domain) {
  try {
    const res = await fetch(`https://${domain}`, {
      method: 'GET',
      headers: { 'User-Agent': 'Mozilla/5.0' },
      signal: AbortSignal.timeout(8000),
      redirect: 'follow',
    })

    const html = await res.text()
    const headers = Object.fromEntries(res.headers.entries())
    const tech = []

    const server = headers['server'] || ''
    const powered = headers['x-powered-by'] || ''
    const cfRay = headers['cf-ray'] || ''

    if (server.toLowerCase().includes('nginx')) tech.push('Nginx')
    if (server.toLowerCase().includes('apache')) tech.push('Apache')
    if (server.toLowerCase().includes('cloudflare')) tech.push('Cloudflare')
    if (cfRay) tech.push('Cloudflare')
    if (powered.toLowerCase().includes('php')) tech.push('PHP')
    if (powered.toLowerCase().includes('express')) tech.push('Express')
    if (powered.toLowerCase().includes('next.js')) tech.push('Next.js')

    if (html.includes('wp-content')) tech.push('WordPress')
    if (html.includes('shopify')) tech.push('Shopify')
    if (html.includes('react')) tech.push('React')
    if (html.includes('vue')) tech.push('Vue.js')
    if (html.includes('angular')) tech.push('Angular')
    if (html.includes('jquery')) tech.push('jQuery')
    if (html.includes('bootstrap')) tech.push('Bootstrap')
    if (html.includes('next')) tech.push('Next.js')
    if (html.includes('gatsby')) tech.push('Gatsby')

    return [...new Set(tech)].length > 0 ? [...new Set(tech)] : ['Unknown']
  } catch (err) {
    console.error('[recon] Tech detection failed:', err.message)
    return ['Unknown']
  }
}

// ── 4. SSL Certificate Analyzer (crt.sh) ────────────────────────────────────
async function fetchSSL(domain) {
  try {
    const res = await fetch(
      `https://crt.sh/?q=${encodeURIComponent(domain)}&output=json`,
      { signal: AbortSignal.timeout(15000) }
    )
    if (!res.ok) return {}

    const data = await res.json()
    if (!data || data.length === 0) return {}

    const cert = data[0]
    const notAfter = cert.not_after
    const notBefore = cert.not_before
    const issuer = cert.issuer_name || 'Unknown'

    const expiryDate = new Date(notAfter)
    const now = new Date()
    const isExpired = expiryDate < now
    const daysLeft = Math.floor((expiryDate - now) / 86400000)
    const expiringSoon = !isExpired && daysLeft < 30

    return {
      issuer,
      issuedDate: notBefore,
      expiryDate: notAfter,
      isExpired,
      expiringSoon,
      daysLeft,
    }
  } catch (err) {
    console.error('[recon] SSL fetch failed:', err.message)
    return {}
  }
}

// ── 5. Security Headers Check ────────────────────────────────────────────────
async function fetchSecurityHeaders(domain) {
  try {
    const res = await fetch(`https://${domain}`, {
      method: 'HEAD',
      signal: AbortSignal.timeout(8000),
      redirect: 'follow',
    })

    const headers = Object.fromEntries(res.headers.entries())

    const checks = [
      { header: 'Strict-Transport-Security', risk: 'High' },
      { header: 'Content-Security-Policy', risk: 'High' },
      { header: 'X-Frame-Options', risk: 'Medium' },
      { header: 'X-Content-Type-Options', risk: 'Medium' },
      { header: 'Referrer-Policy', risk: 'Low' },
      { header: 'Permissions-Policy', risk: 'Low' },
    ]

    return checks.map(({ header, risk }) => ({
      header,
      present: header.toLowerCase() in headers,
      risk,
    }))
  } catch (err) {
    console.error('[recon] Security headers fetch failed:', err.message)
    return []
  }
}

// ── 6. Robots.txt Parser ─────────────────────────────────────────────────────
async function fetchRobots(domain) {
  const result = { disallowed: [], sitemaps: [], sitemapUrls: [] }

  try {
    const res = await fetch(`https://${domain}/robots.txt`, {
      signal: AbortSignal.timeout(10000),
    })
    if (res.ok) {
      const text = await res.text()
      for (const line of text.split('\n')) {
        const trimmed = line.trim()
        if (trimmed.toLowerCase().startsWith('disallow:')) {
          const path = trimmed.split(':')[1]?.trim()
          if (path && path !== '/') result.disallowed.push(path)
        }
        if (trimmed.toLowerCase().startsWith('sitemap:')) {
          const url = trimmed.split(/sitemap:/i)[1]?.trim()
          if (url) result.sitemaps.push(url)
        }
      }
    }
  } catch (err) {
    console.warn('[recon] robots.txt fetch failed:', err.message)
  }

  try {
    const sitemapRes = await fetch(`https://${domain}/sitemap.xml`, {
      signal: AbortSignal.timeout(10000),
    })
    if (sitemapRes.ok) {
      const xml = await sitemapRes.text()
      const matches = xml.match(/<loc>(.*?)<\/loc>/g) || []
      result.sitemapUrls = matches
        .map((m) => m.replace(/<\/?loc>/g, '').trim())
        .slice(0, 30)
    }
  } catch (err) {
    console.warn('[recon] sitemap.xml fetch failed:', err.message)
  }

  return result
}

// ── 7. DNS Records (HackerTarget free) ──────────────────────────────────────
async function fetchDNS(domain) {
  try {
    const res = await fetch(
      `https://api.hackertarget.com/dnslookup/?q=${encodeURIComponent(domain)}`,
      { signal: AbortSignal.timeout(15000) }
    )
    if (!res.ok) return []

    const text = await res.text()

    if (text.startsWith('error') || text.includes('API count exceeded')) {
      console.warn('[recon] DNS lookup rate-limited')
      return []
    }

    const records = []
    for (const line of text.split('\n')) {
      const trimmed = line.trim()
      if (!trimmed) continue
      // Format: "type : value"
      const match = trimmed.match(/^([A-Z0-9]+)\s*:\s*(.+)$/i)
      if (match) {
        records.push({ type: match[1].trim().toUpperCase(), value: match[2].trim() })
      }
    }
    return records
  } catch (err) {
    console.error('[recon] DNS records fetch failed:', err.message)
    return []
  }
}

// ── 8. CVE Lookup (circl.lu free) ───────────────────────────────────────────
async function fetchCVEs(techStack) {
  const results = []
  const limited = [...new Set(techStack.filter((t) => t !== 'Unknown'))].slice(0, 3)

  for (const tech of limited) {
    try {
      const res = await fetch(
        `https://cve.circl.lu/api/search/${encodeURIComponent(tech.toLowerCase())}`,
        { signal: AbortSignal.timeout(12000) }
      )
      if (!res.ok) continue

      const data = await res.json()
      const cveList = Array.isArray(data) ? data : data?.results ?? []

      const cves = cveList.slice(0, 3).map((c) => ({
        id: c.id || c.CVE_ID || 'N/A',
        summary: c.summary || c.description || 'No description available',
        cvss: c.cvss ?? c.cvss_score ?? null,
        published: c.Published || c.published || null,
      }))

      results.push({ tech, cves })
    } catch (err) {
      console.warn(`[recon] CVE fetch failed for ${tech}:`, err.message)
    }
  }

  return results
}

// ── 9. Endpoint discovery ────────────────────────────────────────────────────
async function fetchEndpoints(domain) {
  try {
    const ccRes = await fetch(
      `https://index.commoncrawl.org/CC-MAIN-2024-10-index?url=*.${encodeURIComponent(domain)}&output=json&limit=20`,
      { signal: AbortSignal.timeout(20000) }
    )

    if (ccRes.ok) {
      const text = await ccRes.text()
      const urls = new Set()

      for (const line of text.trim().split('\n')) {
        try {
          const obj = JSON.parse(line)
          if (obj.url) urls.add(obj.url)
        } catch {
          // skip malformed lines
        }
      }

      if (urls.size > 0) return [...urls]
    }
  } catch (err) {
    console.warn('[recon] CommonCrawl failed, trying fallback:', err.message)
  }

  try {
    const htRes = await fetch(
      `https://api.hackertarget.com/pagelinks/?q=https://${encodeURIComponent(domain)}`,
      { signal: AbortSignal.timeout(20000) }
    )

    if (!htRes.ok) return []

    const text = await htRes.text()

    if (text.startsWith('error') || text.includes('API count exceeded')) {
      console.warn('[recon] HackerTarget pagelinks rate-limited')
      return []
    }

    const urls = text
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l.startsWith('http'))

    return [...new Set(urls)]
  } catch (err) {
    console.error('[recon] Endpoint discovery failed entirely:', err.message)
    return []
  }
}

// ── Main recon pipeline ──────────────────────────────────────────────────────
export async function runRecon(scanId, domain) {
  try {
    await connectDB()

    // Step 1: Subdomains (progress: 10)
    await updateStatus(scanId, 'subdomains', 10)
    const subdomains = await fetchSubdomains(domain)

    // Step 2: Port scan (progress: 20)
    await updateStatus(scanId, 'ports', 20, { 'rawResults.subdomains': subdomains })
    const ports = await fetchPorts(domain)

    // Step 3: Tech fingerprint (progress: 30)
    await updateStatus(scanId, 'tech', 30, { 'rawResults.ports': ports })
    const tech = await detectTech(domain)

    // Step 4: SSL Certificate (progress: 40)
    await updateStatus(scanId, 'ssl', 40, { 'rawResults.tech': tech })
    const sslData = await fetchSSL(domain)

    // Step 5: Security Headers (progress: 50)
    await updateStatus(scanId, 'headers', 50, { sslData })
    const headerData = await fetchSecurityHeaders(domain)

    // Step 6: Robots.txt + Sitemap (progress: 60)
    await updateStatus(scanId, 'robots', 60, { headerData })
    const robotsData = await fetchRobots(domain)

    // Step 7: DNS Records (progress: 70)
    await updateStatus(scanId, 'dns', 70, { robotsData })
    const dnsData = await fetchDNS(domain)

    // Step 8: CVE Lookup (progress: 80)
    await updateStatus(scanId, 'cve', 80, { dnsData })
    const cveData = await fetchCVEs(tech)

    // Step 9: Endpoint discovery (progress: 85)
    await updateStatus(scanId, 'endpoints', 85, { cveData })
    const endpoints = await fetchEndpoints(domain)

    // Step 10: AI analysis (progress: 90)
    await updateStatus(scanId, 'analyzing', 90, { 'rawResults.endpoints': endpoints })

    const { summary, riskRating } = await analyzeWithAI({
      domain,
      subdomains: subdomains.slice(0, 20),
      ports: ports.slice(0, 20),
      tech: tech.slice(0, 20),
      endpoints: endpoints.slice(0, 20),
    })

    // Done (progress: 100)
    await Scan.findByIdAndUpdate(scanId, {
      $set: {
        status: 'completed',
        progress: 100,
        aiSummary: summary,
        riskRating,
      },
    })
  } catch (err) {
    console.error('[recon] Error during scan', scanId, ':', err.message)
    console.error('[recon] Stack trace:', err.stack)
    try {
      await connectDB()
      await Scan.findByIdAndUpdate(scanId, { $set: { status: 'failed', progress: 0 } })
      console.log('[recon] Marked scan as failed:', scanId)
    } catch (updateErr) {
      console.error('[recon] Failed to update scan status:', updateErr.message)
    }
  }
}
