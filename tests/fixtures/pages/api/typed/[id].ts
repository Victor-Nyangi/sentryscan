import type { NextApiRequest, NextApiResponse } from 'next'

// VULN: a typed Pages API handler that never branches on req.method
export default async function handler(req: NextApiRequest, res: NextApiResponse): Promise<void> {
  res.json({ id: req.query.id })
}
