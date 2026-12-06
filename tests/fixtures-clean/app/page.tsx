'use client'
import DOMPurify from 'isomorphic-dompurify'

const url = process.env.NEXT_PUBLIC_API_URL
const analytics = process.env.NEXT_PUBLIC_POSTHOG_KEY

export default function Page({ html }: { html: string }) {
  return (
    <div data-url={url} data-a={analytics}
         dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
  )
}
