'use client'
import { createClient } from '@supabase/supabase-js'

// VULN: secret read inside a client component
const token = process.env.STRIPE_SECRET_KEY

export default function Page({ html }: { html: string }) {
  // VULN: unsanitised HTML injection
  return <div dangerouslySetInnerHTML={{ __html: html }} />
}
