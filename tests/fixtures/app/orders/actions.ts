'use server'
import { createClient } from '@/lib/supabase/server'

// VULN: these names only START with an auth word. They are ordinary data
// writes, and none of them checks who is calling.
export async function confirmOrder(id: string) {
  const supabase = await createClient()
  return supabase.from('orders').update({ status: 'confirmed' }).eq('id', id)
}

export async function authorizeRefund(id: string) {
  const supabase = await createClient()
  return supabase.from('refunds').update({ approved: true }).eq('id', id)
}

export async function registerPayment(orderId: string, amount: number) {
  const supabase = await createClient()
  return supabase.from('payments').insert({ order_id: orderId, amount })
}

export async function signContract(id: string) {
  const supabase = await createClient()
  return supabase.from('contracts').update({ signed: true }).eq('id', id)
}

export async function logActivity(event: string) {
  const supabase = await createClient()
  return supabase.from('activity').insert({ event })
}

// Not vulnerabilities: real authentication entry points run for callers who
// have no session yet, so they must stay excluded.
export async function signIn(formData: FormData) {
  const supabase = await createClient()
  return supabase.from('audit').insert({ event: 'login' })
}

export async function signUp(formData: FormData) {
  const supabase = await createClient()
  return supabase.from('audit').insert({ event: 'signup' })
}

export async function resetPassword(formData: FormData) {
  const supabase = await createClient()
  return supabase.from('audit').insert({ event: 'reset' })
}
