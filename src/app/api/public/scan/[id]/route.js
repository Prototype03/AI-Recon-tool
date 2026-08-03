import { NextResponse } from 'next/server'
import mongoose from 'mongoose'
import connectDB from '@/lib/db'
import Scan from '@/models/Scan'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

function isValidObjectId(id) {
  return mongoose.Types.ObjectId.isValid(id)
}

export async function GET(request, { params }) {
  try {
    if (!isValidObjectId(params.id)) {
      return NextResponse.json({ error: 'Invalid scan ID' }, { status: 400 })
    }

    await connectDB()

    const scan = await Scan.findOne({
      _id: params.id,
      isPublic: true,
    }).lean()

    if (!scan) {
      return NextResponse.json({ error: 'Scan not found or not public' }, { status: 404 })
    }

    return NextResponse.json(scan)
  } catch (err) {
    console.error('[GET /api/public/scan/:id] Error:', err.message)
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 })
  }
}
