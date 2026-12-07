import { prisma } from '@/lib/db'
import { requireUser } from '@/lib/guards'

export async function GET(req: Request): Promise<Response> {
  const user = await requireUser()
  return Response.json(await prisma.project.findMany({ where: { ownerId: user.id } }))
}
