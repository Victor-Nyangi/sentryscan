'use client'
import { createClient } from '@supabase/supabase-js'

const sb = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!)

export async function nuke(id: string) {
  // VULN: admin API from the browser
  await sb.auth.admin.deleteUser(id)
}
