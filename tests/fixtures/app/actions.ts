'use server'
import { prisma } from '@/lib/db'

// VULN: server action with no authorisation gate
export async function deleteAccount(userId: string) {
  return prisma.user.delete({ where: { id: userId } })
}
