export default {
  async fetch(request, env) {
    if (request.method !== 'POST') {
      return new Response('Method Not Allowed', { status: 405 });
    }

    const signature = request.headers.get('x-razorpay-signature');
    const webhookSecret = env.RAZORPAY_WEBHOOK_SIGNING_SECRET;

    if (!webhookSecret?.trim()) {
      return Response.json(
        { error: 'Webhook verification is not configured' },
        { status: 503 }
      );
    }

    if (!signature) {
      return Response.json(
        { error: 'Missing signature header' },
        { status: 400 }
      );
    }

    // Read raw body once for both signature verification and JSON parsing
    const rawBody = await request.text();

    const isValid = await verifyRazorpaySignature(rawBody, signature, webhookSecret);
    if (!isValid) {
      return Response.json({ error: 'Invalid signature' }, { status: 400 });
    }

    try {
      const eventData = JSON.parse(rawBody);

      if (
        eventData.event === 'payment.captured' ||
        eventData.event === 'order.paid'
      ) {
        const paymentEntity =
          eventData.payload?.payment?.entity ||
          eventData.payload?.order?.entity ||
          {};

        const notes = paymentEntity.notes || {};

        const id = paymentEntity.id || `INV-${Date.now()}`;
        const customerName =
          paymentEntity.email ||
          paymentEntity.contact ||
          notes.customer_name ||
          'Guest';
        const items =
          typeof notes.items === 'string'
            ? notes.items
            : JSON.stringify(notes);
        const totalAmount = paymentEntity.amount
          ? Number(paymentEntity.amount) / 100
          : 0;
        const status = paymentEntity.status || 'paid';
        const machineId = notes.machine_id || 'DEFAULT_MACHINE';
        const createdAt = new Date().toISOString();

        // Insert directly using the D1 binding (env.DB)
        await env.DB.prepare(
          `INSERT INTO invoices (id, customer_name, items, total_amount, status, machine_id, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`
        )
          .bind(
            id,
            customerName,
            items,
            totalAmount,
            status,
            machineId,
            createdAt
          )
          .run();
      }

      return Response.json({ status: 'success' }, { status: 200 });
    } catch (err) {
      console.error('Webhook processing error:', err);
      return Response.json(
        { error: 'Internal server error' },
        { status: 500 }
      );
    }
  },
};

async function verifyRazorpaySignature(rawBody, receivedHex, secret) {
  const encoder = new TextEncoder();

  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const signatureBuffer = await crypto.subtle.sign(
    'HMAC',
    key,
    encoder.encode(rawBody)
  );

  // Convert ArrayBuffer to lowercase hex string to match Razorpay's header
  const expectedHex = [...new Uint8Array(signatureBuffer)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  if (expectedHex.length !== receivedHex.length) {
    return false;
  }

  // Constant-time comparison to prevent timing attacks
  let mismatch = 0;
  for (let i = 0; i < expectedHex.length; i++) {
    mismatch |= expectedHex.charCodeAt(i) ^ receivedHex.charCodeAt(i);
  }
  return mismatch === 0;
}
