// Constant markup: a string literal and a template literal with no
// substitutions carry nothing a user controls.
export function Divider() {
  return <hr dangerouslySetInnerHTML={{ __html: '<span>&middot;</span>' }} />
}

export function Notice() {
  return <p dangerouslySetInnerHTML={{ __html: `&copy; Example Ltd. All rights reserved.` }} />
}
