'use server'
import { prisma } from '@/lib/db'
import { requireUser } from '@/lib/guards'

export async function markInvoicePaid(id: string) {
  const user = await requireUser()
  return prisma.invoice.update({ where: { id, ownerId: user.id }, data: { paid: true } })
}

export async function addNote(text: string) {
  const user = await requireUser()
  return prisma.note.create({ data: { text, authorId: user.id }, select: { id: true } })
}
