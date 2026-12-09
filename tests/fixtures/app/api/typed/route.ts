import { prisma } from '@/lib/db'

// VULN: a typed route handler with no auth check
export async function GET(req: Request): Promise<Response> {
  return Response.json(await prisma.project.findMany())
}
