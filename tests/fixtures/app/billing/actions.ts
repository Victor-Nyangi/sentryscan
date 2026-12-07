'use server'
import { prisma } from '@/lib/db'

// VULN: Prisma's usual multi-key shapes, with no authorization check. The
// data-access helper used to recognise only single-key objects.
export async function markInvoicePaid(id: string) {
  return prisma.invoice.update({ where: { id }, data: { paid: true } })
}

export async function addNote(text: string) {
  return prisma.note.create({ data: { text }, select: { id: true } })
}
