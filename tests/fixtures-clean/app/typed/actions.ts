'use server'
import { prisma } from '@/lib/db'
import { requireUser } from '@/lib/guards'

export async function archiveProject(id: string): Promise<void> {
  const user = await requireUser()
  await prisma.project.updateMany({ where: { id, ownerId: user.id }, data: { archived: true } })
}

export async function removeRecord<T extends string>(id: T): Promise<{ ok: boolean }> {
  const user = await requireUser()
  await prisma.record.deleteMany({ where: { id, ownerId: user.id } })
  return { ok: true }
}
