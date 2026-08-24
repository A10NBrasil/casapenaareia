// Bloqueia acesso a qualquer página do site sem cookie de sessão válido (ver netlify/functions/login.js).
// Sem este arquivo, a tela de login é decorativa: index.html fica acessível direto por URL.
const SECRET = Deno.env.get('AUTH_SECRET') || 'change-in-prod';

const BYPASS_PREFIXES = ['/login', '/.netlify/'];
const BYPASS_EXTENSIONS = ['.jpg', '.jpeg', '.png', '.webp', '.svg', '.ico', '.mp4', '.css', '.js', '.json', '.woff', '.woff2'];

function shouldBypass(pathname) {
  const lower = pathname.toLowerCase();
  if (BYPASS_PREFIXES.some((p) => lower.startsWith(p))) return true;
  return BYPASS_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

async function hmacHex(message, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function hasValidSession(context) {
  const cookie = context.cookies.get('auth-session');
  if (!cookie) return false;

  const separatorIndex = cookie.lastIndexOf('.');
  if (separatorIndex === -1) return false;

  const cookieValue = cookie.slice(0, separatorIndex);
  const signature = cookie.slice(separatorIndex + 1);

  try {
    const decoded = atob(cookieValue);
    const expectedSignature = await hmacHex(decoded, SECRET);
    if (expectedSignature !== signature) return false;

    const session = JSON.parse(decoded);
    return typeof session.expires === 'number' && session.expires > Date.now();
  } catch (_err) {
    return false;
  }
}

export default async (request, context) => {
  const url = new URL(request.url);
  if (shouldBypass(url.pathname)) {
    return context.next();
  }

  if (await hasValidSession(context)) {
    return context.next();
  }

  return Response.redirect(new URL('/login', url.origin), 302);
};

export const config = { path: '/*' };
