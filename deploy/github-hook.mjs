import { createHmac, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { open } from 'node:fs/promises';
import { createServer } from 'node:http';

const secret = readFileSync(process.env.CREDENTIALS_DIRECTORY + '/github-secret', 'utf8').trim();
if (!secret) throw new Error('GitHub webhook secret is empty');

const pending = '/data/hook/oneauth/inbox/pending';
const maxPayload = 25 * 1024 * 1024;
const reply = (res, status) => res.writeHead(status).end();

createServer({ requestTimeout: 15_000 }, async (req, res) => {
  if (req.url !== '/hooks/oneauth') return reply(res, 404);
  if (req.method !== 'POST') return reply(res, 405);

  const signature = req.headers['x-hub-signature-256'];
  if (!/^sha256=[a-f0-9]{64}$/.test(signature ?? '')) return reply(res, 403);

  try {
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > maxPayload) return reply(res, 413);
      chunks.push(chunk);
    }
    const body = Buffer.concat(chunks, size);
    const digest = createHmac('sha256', secret).update(body).digest();
    if (!timingSafeEqual(digest, Buffer.from(signature.slice(7), 'hex'))) return reply(res, 403);

    let payload;
    try {
      payload = JSON.parse(body);
    } catch {
      return reply(res, 400);
    }
    if (payload?.repository?.full_name !== 'tans/oneauth') return reply(res, 403);
    if (req.headers['x-github-event'] !== 'push' || payload.ref !== 'refs/heads/main' || payload.deleted) {
      return reply(res, 204);
    }

    const marker = await open(pending, 'a', 0o600);
    await marker.close();
    reply(res, 202);
  } catch (error) {
    console.error('OneAuth webhook could not queue deployment:', error.code || error.name);
    reply(res, 500);
  }
}).listen(3495, '127.0.0.1');
