import { auth } from '@/lib/auth'
import { prisma } from '@/lib/db'

export async function GET(req: Request) {
  const session = await auth()
  if (!session) return new Response('Unauthorized', { status: 401 })
  return Response.json(await prisma.item.findMany({ where: { userId: session.user.id } }))
}

export async function POST(req: Request) {
  const session = await getServerSession()
  if (!session) return new Response('Unauthorized', { status: 401 })
  const { id } = await req.json()
  return Response.json(await prisma.$queryRaw`SELECT * FROM items WHERE id = ${id}`)
}

export const DELETE = async (req: Request) => {
  const session = await auth()
  if (!session) return new Response('Unauthorized', { status: 401 })
  await prisma.item.deleteMany({ where: { userId: session.user.id } })
  return new Response(null, { status: 204 })
}
