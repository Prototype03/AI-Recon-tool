import { NextResponse } from 'next/server'
import { getServerSession } from 'next-auth'
import mongoose from 'mongoose'
import { authOptions } from '@/lib/auth'
import connectDB from '@/lib/db'
import Scan from '@/models/Scan'
import { runRecon } from '@/lib/recon'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

function isValidObjectId(id) {
  return mongoose.Types.ObjectId.isValid(id)
}

export async function POST(request, { params }) {
  try {
    const session = await getServerSession(authOptions)
    if (!session?.user?.id) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
    }

    if (!isValidObjectId(params.id)) {
      return NextResponse.json({ error: 'Invalid scan ID' }, { status: 400 })
    }

    await connectDB()

    const scan = await Scan.findOneAndUpdate(
      {
        _id: params.id,
        userId: session.user.id,
        status: { $in: ['completed', 'failed'] },
      },
      {
        $set: {
          status: 'queued',
          progress: 0,
          rawResults: {},
          sslData: {},
          headerData: [],
          robotsData: {},
          dnsData: [],
          cveData: [],
          aiSummary: null,
          riskRating: null,
        },
      },
      { new: true }
    ).lean()

    if (!scan) {
      return NextResponse.json(
        { error: 'Scan not found or not in a rescannnable state' },
        { status: 404 }
      )
    }

    // Fire and forget
    runRecon(scan._id.toString(), scan.domain)

    return NextResponse.json(scan)
  } catch (err) {
    console.error('[POST /api/scans/:id/rescan] Error:', err.message)
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 })
  }
}
