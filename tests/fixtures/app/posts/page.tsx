type Post = { title: string; body?: string }

// VULN: the '' fallback is a string literal, but the value rendered is the
// post body. Only the fallback is safe.
export default function PostPage({ post }: { post: Post }) {
  return <article dangerouslySetInnerHTML={{ __html: post.body || '' }} />
}
