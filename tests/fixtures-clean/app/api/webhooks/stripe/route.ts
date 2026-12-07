import { prisma } from '@/lib/db'
import { stripe } from '@/lib/stripe'

// Provider webhooks authenticate by signature, not session, and sit under an
// ignored path. The arrow form must honour the same path ignores.
export const POST = async (req: Request) => {
  const sig = req.headers.get('stripe-signature') ?? ''
  const event = stripe.webhooks.constructEvent(await req.text(), sig, process.env.STRIPE_WEBHOOK_SECRET!)
  await prisma.payment.updateMany({ where: { intent: event.id }, data: { paid: true } })
  return new Response(null, { status: 200 })
}
