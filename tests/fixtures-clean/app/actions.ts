import { cookies } from 'next/headers'
import { createClient } from '@/lib/supabase/server'
import { requireAuthenticatedUser } from '@/lib/guards'
'use server'
import { auth } from '@/lib/auth'
import { prisma } from '@/lib/db'

export async function deleteAccount(userId: string) {
  const session = await auth()
  if (session?.user.id !== userId) throw new Error('Forbidden')
  return prisma.user.delete({ where: { id: userId } })
}

// Public by definition: no session exists yet when these run.
export async function signInAction(formData: FormData) {
  const supabase = await createClient()
  return supabase.from('audit').insert({ event: 'login' })
}

export async function resetPasswordAction(formData: FormData) {
  const supabase = await createClient()
  return supabase.from('audit').insert({ event: 'reset' })
}

// Cookie-only: there is no data to authorize access to.
export async function setThemeAction(formData: FormData) {
  const store = await cookies()
  store.delete('theme')
}

// The auth gate lives in a helper, so the session call is one level of
// indirection away from this body.
export async function listMine() {
  const { supabase, user } = await requireAuthenticatedUser('/')
  return supabase.from('items').select('*').eq('user_id', user.id)
}

// The arrow form, gated.
export const deletePost = async (id: string) => {
  const session = await auth()
  if (!session) throw new Error('Unauthorized')
  return prisma.post.delete({ where: { id, authorId: session.user.id } })
}
