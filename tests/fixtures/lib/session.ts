import { cookies } from 'next/headers'
import jwt from 'jsonwebtoken'
import { prisma } from './db'

export function setSession(value: string) {
  // VULN: no httpOnly
  cookies().set('session_token', value, { secure: true, sameSite: 'lax' })
}

export function check(token: string, secret: string) {
  // VULN: 'none' accepted
  return jwt.verify(token, secret, { algorithms: ['none', 'HS256'] })
}

export async function lookup(email: string) {
  const sql = `SELECT * FROM users WHERE email = '${email}'`
  // VULN: pre-built string, not a tagged template
  return prisma.$queryRaw(sql)
}
