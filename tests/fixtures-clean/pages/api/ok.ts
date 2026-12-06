import type { NextApiRequest, NextApiResponse } from 'next'

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') return res.status(405).end()
  res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com')
  const r = await fetch('https://api.example.com/v1/items')
  res.json(await r.json())
}
