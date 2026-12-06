import type { NextApiRequest, NextApiResponse } from 'next'
import { exec } from 'child_process'
import crypto from 'crypto'
import jwt from 'jsonwebtoken'

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  // VULN: SSRF - user-controlled fetch target
  const r = await fetch(req.query.url as string)

  // VULN: command injection
  exec(`convert ${req.query.file}`)

  // VULN: md5 for passwords
  const hash = crypto.createHash('md5').update(req.body.password).digest('hex')

  // VULN: Math.random for a security token
  const resetToken = Math.random().toString(36)

  // VULN: unverified JWT decode used as auth
  const user = jwt.decode(req.headers.authorization!)

  // VULN: wildcard CORS with credentials
  res.setHeader('Access-Control-Allow-Origin', '*')
  res.setHeader('Access-Control-Allow-Credentials', 'true')

  res.json({ r, hash, resetToken, user })
}

export function go(req: any, res: any) {
  // VULN: open redirect
  res.redirect(req.query.next)
}
