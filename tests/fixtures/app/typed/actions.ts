'use server'
import { prisma } from '@/lib/db'

// VULN: a return-type annotation used to hide the whole function from the
// rule, so most real-world actions were never checked.
export async function archiveProject(id: string): Promise<void> {
  await prisma.project.updateMany({ where: { id }, data: { archived: true } })
}

// VULN: and type parameters as well.
export async function removeRecord<T extends string>(id: T): Promise<{ ok: boolean }> {
  await prisma.record.deleteMany({ where: { id } })
  return { ok: true }
}
