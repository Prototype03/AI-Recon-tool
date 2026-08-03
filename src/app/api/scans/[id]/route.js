import { NextResponse } from 'next/server'
import { getServerSession } from 'next-auth'
import mongoose from 'mongoose'
import { authOptions } from '@/lib/auth'
import connectDB from '@/lib/db'
import Scan from '@/models/Scan'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

function isValidObjectId(id) {
  return mongoose.Types.ObjectId.isValid(id)
}

export async function GET(request, { params }) {
  try {
    const session = await getServerSession(authOptions)
    if (!session?.user?.id) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
    }

    if (!isValidObjectId(params.id)) {
      return NextResponse.json({ error: 'Invalid scan ID' }, { status: 400 })
    }

    await connectDB()

    const scan = await Scan.findOne({
      _id: params.id,
      userId: session.user.id,
    }).lean()

    if (!scan) {
      return NextResponse.json({ error: 'Scan not found' }, { status: 404 })
    }

    return NextResponse.json(scan)
  } catch (err) {
    console.error('[GET /api/scans/:id] Error:', err.message)
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 })
  }
}

export async function PATCH(request, { params }) {
  try {
    const session = await getServerSession(authOptions)
    if (!session?.user?.id) {
      return NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
    }

    if (!isValidObjectId(params.id)) {
      return NextResponse.json({ error: 'Invalid scan ID' }, { status: 400 })
    }

    const body = await request.json()

    // Allow whitelisted fields including isPublic
    const allowedFields = ['status', 'rawResults', 'aiSummary', 'riskRating', 'isPublic']
    const updateData = {}
    for (const field of allowedFields) {
      if (body[field] !== undefined) {
        updateData[field] = body[field]
      }
    }

    if (Object.keys(updateData).length === 0) {
      return NextResponse.json({ error: 'No valid fields to update' }, { status: 400 })
    }

    await connectDB()

    const scan = await Scan.findOneAndUpdate(
      { _id: params.id, userId: session.user.id },
      { $set: updateData },
      { new: true }
    ).lean()

    if (!scan) {
      return NextResponse.json({ error: 'Scan not found' }, { status: 404 })
    }

    return NextResponse.json(scan)
  } catch (err) {
    console.error('[PATCH /api/scans/:id] Error:', err.message)
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 })
  }
}
