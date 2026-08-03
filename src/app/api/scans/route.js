import { NextResponse } from 'next/server'
import { getServerSession } from 'next-auth'
import { authOptions } from '@/lib/auth'
import connectDB from '@/lib/db'
import Scan from '@/models/Scan'
import { runRecon } from '@/lib/recon'

// Keep Node.js runtime (not edge) so background tasks can complete
export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export async function GET() {
  try {
    const session = await getServerSession(authOptions)
    if (!session?.user?.id) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
    }

    await connectDB()
    const scans = await Scan.find({ userId: session.user.id })
      .sort({ createdAt: -1 })
      .lean()

    return NextResponse.json(scans)
  } catch (err) {
    console.error('[GET /api/scans] Error:', err.message)
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 })
  }
}

export async function POST(request) {
  try {
    const session = await getServerSession(authOptions)
    if (!session?.user?.id) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
    }

    const body = await request.json()
    const { domain } = body

    if (!domain || typeof domain !== 'string') {
      return NextResponse.json({ error: 'Domain is required' }, { status: 400 })
    }

    // Sanitize domain — strip protocol/path, lowercase
    const cleanDomain = domain
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//i, '')
      .replace(/\/.*$/, '')

    if (!cleanDomain || cleanDomain.length > 253) {
      return NextResponse.json({ error: 'Invalid domain' }, { status: 400 })
    }

    await connectDB()

    const scan = await Scan.create({
      domain: cleanDomain,
      status: 'pending',
      rawResults: {},
      userId: session.user.id,
    })

    // Fire-and-forget recon (non-blocking)
    Promise.resolve()
      .then(() => runRecon(scan._id.toString(), cleanDomain))
      .catch((err) => console.error('[runRecon background]', err.message))

    return NextResponse.json(scan.toObject(), { status: 201 })
  } catch (err) {
    console.error('[POST /api/scans] Error:', err.message)
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 })
  }
}
