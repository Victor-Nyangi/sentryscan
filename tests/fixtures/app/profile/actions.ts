'use server'
import { createClient } from '@/lib/supabase/server'
import { getUserProfile, loadAccountData, checkUserExists, requireConfigured } from '@/lib/data'

// VULN: getUserProfile is a data fetch, not an auth gate. Anyone can call this
// with any id and rewrite that user's bio.
export async function updateBio(id: string, bio: string) {
  const profile = await getUserProfile(id)
  const supabase = await createClient()
  return supabase.from('profiles').update({ bio }).eq('id', profile.id)
}

// VULN: neither a data loader nor an existence check authorizes the caller.
export async function closeAccount(id: string) {
  if (!(await checkUserExists(id))) throw new Error('No such user')
  const account = await loadAccountData(id)
  const supabase = await createClient()
  return supabase.from('accounts').delete().eq('id', account.id)
}

// VULN: requireConfigured checks environment variables, not the caller.
export async function exportAll() {
  requireConfigured()
  const supabase = await createClient()
  return supabase.from('profiles').select('*')
}

// VULN: supabase.auth.getSession() reads the session from cookies without
// revalidating it. Supabase says not to trust it for server-side checks.
export async function deleteDraft(id: string) {
  const supabase = await createClient()
  const { data: { session } } = await supabase.auth.getSession()
  if (!session) throw new Error('Unauthorized')
  return supabase.from('drafts').delete().eq('id', id)
}
