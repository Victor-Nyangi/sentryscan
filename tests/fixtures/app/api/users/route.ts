import { prisma } from '@/lib/db'

// VULN: no auth check in an exported route handler
export async function GET(req: Request) {
  const users = await prisma.user.findMany()
  return Response.json(users)
}

export async function POST(req: Request) {
  const { id } = await req.json()
  // VULN: raw SQL built from user input
  return Response.json(await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE id = ${id}`))
}
