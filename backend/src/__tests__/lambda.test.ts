// Drives the webhooks through the real Lambda handler with API Gateway v2
// events. Every other route test uses app.request(), which skips the adapter —
// but both webhook signatures cover the raw body, so the adapter's body
// decoding (plain or base64) must be byte-exact for payments to be recorded.
import { createHmac } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../email.js', async () => ({
	...(await vi.importActual<typeof import('../email.js')>('../email.js')),
	sendEmail: vi.fn()
}));
vi.mock('../orders-store.js', () => ({
	createOrder: vi.fn(),
	getOrderByRef: vi.fn(),
	updateOrderStatus: vi.fn(),
	updateOrderTracking: vi.fn(),
	updateOrderInternalNotes: vi.fn(),
	recordFailedItn: vi.fn()
}));

import { handler } from '../lambda.js';
import * as ordersStore from '../orders-store.js';

const REF = 'MG-260413-AB12';

async function post(path: string, headers: Record<string, string>, body: string, base64: boolean) {
	const event = {
		version: '2.0',
		routeKey: '$default',
		rawPath: path,
		rawQueryString: '',
		headers: { host: 'api.example.com', ...headers },
		requestContext: {
			http: { method: 'POST', path, protocol: 'HTTP/1.1', sourceIp: '127.0.0.1', userAgent: 'vitest' },
			domainName: 'api.example.com',
			requestId: 'test',
			stage: '$default'
		},
		body: base64 ? Buffer.from(body, 'utf8').toString('base64') : body,
		isBase64Encoded: base64
	};
	return (await handler(event as unknown as Parameters<typeof handler>[0])) as {
		statusCode: number;
		body: string;
	};
}

describe.each([
	['plain', false],
	['base64', true]
])('webhooks through the Lambda adapter (%s body)', (_name, base64) => {
	beforeEach(() => {
		vi.stubEnv('PAYFAST_PASSPHRASE', 'test-passphrase');
		vi.spyOn(console, 'warn').mockImplementation(() => {});
		vi.mocked(ordersStore.updateOrderStatus).mockReset();
		vi.mocked(ordersStore.getOrderByRef).mockReset();
		vi.mocked(ordersStore.getOrderByRef).mockResolvedValue({
			orderRef: REF,
			status: 'pending_payment',
			amountZar: 450
		} as unknown as Awaited<ReturnType<typeof ordersStore.getOrderByRef>>);
	});

	describe('PayFast ITN', () => {
		// PHP urlencode output, empty fields included: re-encoding any of this
		// would change the signed bytes.
		const signed =
			`m_payment_id=${REF}&pf_payment_id=1234567&payment_status=COMPLETE` +
			'&item_name=Caf%C3%A9+screen+%28large%29%7E&item_description=&amount_gross=450.00&custom_str1=';
		// Fixed vector, computed outside this codebase with md5sum over
		// `<signed>&passphrase=test-passphrase` (PayFast's signature scheme).
		const signature = '28c51e11b8d5aeef45184417de228808';
		const headers = { 'content-type': 'application/x-www-form-urlencoded' };

		it('records the payment when the raw-body signature matches', async () => {
			const res = await post('/webhooks/payfast-itn', headers, `${signed}&signature=${signature}`, base64);
			expect(res.statusCode).toBe(200);
			expect(ordersStore.updateOrderStatus).toHaveBeenCalledWith(REF, {
				status: 'payment_received',
				paymentId: '1234567'
			});
		});

		it('ignores a tampered body', async () => {
			const tampered = signed.replace('450.00', '450.01');
			const res = await post('/webhooks/payfast-itn', headers, `${tampered}&signature=${signature}`, base64);
			expect(res.statusCode).toBe(200);
			expect(ordersStore.updateOrderStatus).not.toHaveBeenCalled();
		});
	});

	describe('Sanity order webhook', () => {
		// Whitespace and multi-byte characters that a parse/stringify round
		// trip or a wrong charset would alter. `_type` stops it before email.
		const body = '{ "_type": "note",\n  "title": "Café – 屏风 🪟" }';
		const v1 = createHmac('sha256', 'test-webhook-secret').update(`1234567890.${body}`).digest('base64url');
		const headers = { 'content-type': 'application/json', 'sanity-webhook-signature': `t=1234567890,v1=${v1}` };

		it('accepts a valid raw-body signature', async () => {
			const res = await post('/webhooks/sanity-order', headers, body, base64);
			expect(res.statusCode).toBe(200);
			expect(JSON.parse(res.body)).toEqual({ ok: true, skipped: 'not an order document' });
		});

		it('rejects a tampered body with 401', async () => {
			const res = await post('/webhooks/sanity-order', headers, body.replace('Café', 'Cafe'), base64);
			expect(res.statusCode).toBe(401);
		});
	});
});
