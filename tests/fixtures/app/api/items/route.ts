import { prisma } from '@/lib/db'

// VULN: an arrow-function route handler with no auth check
export const DELETE = async (req: Request) => {
  await prisma.item.deleteMany({})
  return new Response(null, { status: 204 })
}
