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

// Supabase's server-side checks: getUser() revalidates with the auth server,
// getClaims() verifies the JWT.
export async function deleteDraft(id: string) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) throw new Error('Unauthorized')
  return supabase.from('drafts').delete().eq('id', id).eq('owner', user.id)
}

export async function archiveDraft(id: string) {
  const supabase = await createClient()
  const { data } = await supabase.auth.getClaims()
  if (!data) throw new Error('Unauthorized')
  return supabase.from('drafts').update({ archived: true }).eq('id', id).eq('owner', data.claims.sub)
}

// Gate-shaped helpers, one call away.
export async function renameItem(id: string, name: string) {
  const user = await getCurrentUser()
  if (!user) throw new Error('Unauthorized')
  return prisma.item.updateMany({ where: { id, ownerId: user.id }, data: { name } })
}

export async function removeMember(id: string) {
  await requireOrgAdmin()
  return prisma.member.delete({ where: { id } })
}
