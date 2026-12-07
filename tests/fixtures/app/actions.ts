'use server'
import { prisma } from '@/lib/db'
import { supabase } from '@/lib/supabase'

// VULN: server action with no authorisation gate
export async function deleteAccount(userId: string) {
  return prisma.user.delete({ where: { id: userId } })
}

// VULN: the arrow form is a server action too
export const deletePost = async (id: string) => {
  await supabase.from('posts').delete().eq('id', id)
}

// VULN: and so is an async function expression
export const purgePosts = async function () {
  return prisma.post.deleteMany({})
}
