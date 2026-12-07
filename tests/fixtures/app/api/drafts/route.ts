import { createClient } from '@/lib/supabase/server'

// VULN: getSession() is not a server-side authorization check
export async function GET(req: Request) {
  const supabase = await createClient()
  const { data: { session } } = await supabase.auth.getSession()
  if (!session) return new Response('Unauthorized', { status: 401 })
  return Response.json(await supabase.from('drafts').select('*'))
}
