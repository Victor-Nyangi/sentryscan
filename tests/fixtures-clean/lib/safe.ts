import { cookies } from 'next/headers'
import crypto from 'crypto'
import jwt from 'jsonwebtoken'
import { execFile } from 'child_process'
import { createClient } from '@supabase/supabase-js'

export const admin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!)

export function setSession(value: string) {
  cookies().set('session_token', value, { httpOnly: true, secure: true, sameSite: 'lax' })
}

export const resetToken = crypto.randomBytes(32).toString('hex')
export const pwHash = crypto.createHash('sha256')

export function check(token: string, secret: string) {
  return jwt.verify(token, secret, { algorithms: ['HS256'] })
}

export function convert(file: string) {
  execFile('convert', [file])
}

const ALLOWED = new Set(['/dashboard', '/settings'])
export function safeRedirect(next: string) {
  return ALLOWED.has(next) ? next : '/'
}
