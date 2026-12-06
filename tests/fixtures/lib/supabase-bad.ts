import { createClient } from '@supabase/supabase-js'

// VULN: service role key exposed to the browser bundle
export const admin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!
)

// VULN: service_role key variable handed to a client-reachable module
const SERVICE_ROLE = process.env.SUPABASE_SERVICE_ROLE_KEY!
export const admin2 = createClient(process.env.SUPABASE_URL!, SERVICE_ROLE)

// VULN: generic secret exposed to the client bundle
export const stripe = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY
