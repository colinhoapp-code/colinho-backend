import { createServer } from 'node:http'
import { createHash, randomBytes, randomUUID, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto'
import { promisify } from 'node:util'
import { createConnection } from 'node:net'
import { connect as connectTls } from 'node:tls'
import { readFileSync } from 'node:fs'
import { MongoClient } from 'mongodb'

const scrypt = promisify(scryptCallback)
const PASSWORD_LENGTH = 64
const SCRYPT_OPTIONS = { N: 32_768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }
const DUMMY_SALT = Buffer.from('colinho-auth-dummy-salt-v1')
const termsVersion = process.env.TERMS_VERSION ?? 'local-dev-1'
const privacyVersion = process.env.PRIVACY_VERSION ?? 'local-dev-1'
const legalDocumentDefaults = {
  terms: {
    title: 'Termos de uso do colinho-app',
    body: `# Termos de uso\n\nO colinho-app ajuda responsáveis a organizar informações de cuidados e lembranças da criança. O app não substitui orientação profissional, prontuário ou comprovante oficial de vacinação. Confira informações de saúde com a equipe responsável.\n\nA conta exige nome, e-mail e senha. Use uma senha que não compartilhe com outras pessoas e proteja o acesso ao aparelho.\n\nNeste momento, registros da caderneta e fotos permanecem no armazenamento deste dispositivo. Eles ainda não são sincronizados com a conta nem enviados ao backend. Evite cadastrar informações que não sejam necessárias.\n\nVocê pode parar de usar o serviço e sair da conta pelo app. Para dúvidas ou solicitações sobre a conta, escreva para ${process.env.CONTACT_EMAIL || 'suporte@colinho.app'}.\n\nA versão destes termos é **${termsVersion}**.`,
  },
  privacy: {
    title: 'Política de privacidade do colinho-app',
    body: `# Política de privacidade\n\n## Dados tratados\n\nO backend recebe nome, e-mail, hash da senha, dados técnicos de sessão e o registro das versões dos termos e desta política aceitas. A senha não é armazenada em texto aberto.\n\n## Caderneta, fotos e permissões\n\nOs registros da caderneta e as fotos ficam no armazenamento local do aparelho nesta versão e não são enviados ao backend. O acesso à câmera e ao microfone só é solicitado pelo sistema quando o app precisa deles; negar uma permissão não impede o uso das outras funções. O app ainda não grava nem envia áudio por voz.\n\n## Armazenamento e segurança\n\nOs dados de conta, sessões e aceite ficam no MongoDB configurado pelo serviço. O Redis, quando configurado, é usado atualmente apenas no teste de disponibilidade. Tokens ficam no armazenamento seguro do dispositivo.\n\n## Seus direitos e contato\n\nPara solicitar informações, correção ou exclusão dos dados da conta, contate ${process.env.CONTACT_EMAIL || 'suporte@colinho.app'}. A solicitação pode exigir confirmação de identidade.\n\nEsta política é informativa e deve ser revisada pelo responsável pelo serviço antes de uso público. A versão é **${privacyVersion}**.`,
  },
}
const port = Number(process.env.PORT ?? process.env.BACKEND_PORT ?? 4310)
const openapiSource = readFileSync(new URL('./openapi.yaml', import.meta.url), 'utf8')
const envPaths = [new URL('./.env', import.meta.url), new URL('../.env', import.meta.url)]
const authRateLimits = new Map()
let mongoClient
let mongoDatabasePromise

function send(response, status, body) {
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'authorization,content-type',
    'access-control-allow-methods': 'GET,POST,OPTIONS',
  })
  response.end(JSON.stringify(body))
}

const tokenHash = (token) => createHash('sha256').update(token).digest('hex')

async function derivePassword(password, salt) {
  return await scrypt(password, salt, PASSWORD_LENGTH, SCRYPT_OPTIONS)
}

function normalizeEmail(value) {
  if (typeof value !== 'string') return undefined
  const email = value.trim().toLowerCase()
  return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/u.test(email) ? email : undefined
}

function normalizeName(value) {
  if (typeof value !== 'string') return undefined
  const name = value.trim().replace(/\s+/gu, ' ')
  return name.length >= 2 && name.length <= 80 && !/[\u0000-\u001f\u007f]/u.test(name) ? name : undefined
}

function passwordProblem(value) {
  if (typeof value !== 'string' || value.length === 0)
    return { error: 'invalid_password', message: 'Informe uma senha.' }
  if (value.length < 8)
    return { error: 'password_too_short', message: 'A senha precisa ter pelo menos 8 caracteres.' }
  if (value.length > 128)
    return { error: 'password_too_long', message: 'A senha pode ter no máximo 128 caracteres.' }
  if (!/^[\x21-\x7e]+$/u.test(value))
    return {
      error: 'password_invalid_characters',
      message: 'Use letras, números e símbolos comuns, sem espaços, acentos ou emojis.',
    }
  return undefined
}

function sendAuthError(response, status, error, message) {
  return send(response, status, { error, message })
}

async function getDatabase() {
  const uri = readMongoUri()
  if (!uri || uri.includes('<') || uri.includes('SUA_SENHA_AQUI')) {
    throw new Error('MONGODB_URI não configurada')
  }
  if (!mongoDatabasePromise) {
    mongoDatabasePromise = (async () => {
      mongoClient = new MongoClient(uri, { serverSelectionTimeoutMS: 5000 })
      await mongoClient.connect()
      const database = mongoClient.db(process.env.MONGODB_DB || 'colinho_baby')
      await Promise.all([
        database.collection('users').createIndex({ email: 1 }, { unique: true }),
        database.collection('sessions').createIndex({ accessHash: 1 }, { unique: true }),
        database.collection('sessions').createIndex({ refreshHash: 1 }, { unique: true }),
        database.collection('sessions').createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
        database.collection('legal_acceptances').createIndex(
          { userId: 1, termsVersion: 1, privacyVersion: 1 },
          { unique: true },
        ),
        database.collection('legal_documents').createIndex({ kind: 1, version: 1 }, { unique: true }),
        database.collection('families').createIndex({ ownerUserId: 1, createdAt: 1 }),
      ])
      const documents = database.collection('legal_documents')
      await Promise.all(Object.entries(legalDocumentDefaults).map(([kind, document]) => {
        const version = kind === 'terms' ? termsVersion : privacyVersion
        return documents.updateOne(
          { kind, version },
          { $setOnInsert: { kind, version, ...document, updatedAt: new Date().toISOString() } },
          { upsert: true },
        )
      }))
      return database
    })().catch(async (error) => {
      mongoDatabasePromise = undefined
      await mongoClient?.close().catch(() => {})
      mongoClient = undefined
      throw error
    })
  }
  return mongoDatabasePromise
}

function readMongoUri() {
  for (const envPath of envPaths) {
    try {
      const line = readFileSync(envPath, 'utf8').match(/^\s*MONGODB_URI\s*=\s*(.*)\s*$/m)
      if (line) {
        const value = line[1].trim()
        if (!value) continue
        return value.length >= 2 && ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))
          ? value.slice(1, -1)
          : value
      }
    } catch {
      // Try the other supported local env location.
    }
  }
  return process.env.MONGODB_URI?.trim() ?? ''
}

async function mongoPing() {
  if (!readMongoUri()) return 'not_configured'
  try {
    await (await getDatabase()).command({ ping: 1 })
    return 'connected'
  } catch {
    return 'unavailable'
  }
}

async function createTokens(userId) {
  const accessToken = randomBytes(32).toString('base64url')
  const refreshToken = randomBytes(48).toString('base64url')
  const accessHash = tokenHash(accessToken)
  const refreshHash = tokenHash(refreshToken)
  const sessionId = randomUUID()
  const now = Date.now()
  await (await getDatabase()).collection('sessions').insertOne({
    _id: sessionId,
    userId,
    sessionId,
    accessHash,
    refreshHash,
    accessExpiresAt: new Date(now + 15 * 60 * 1000),
    expiresAt: new Date(now + 30 * 24 * 60 * 60 * 1000),
  })
  return { accessToken, refreshToken, expiresIn: 15 * 60 }
}

function publicUser(user) {
  return { id: user.id ?? user._id, name: user.name, email: user.email }
}

function authRateLimited(request) {
  const now = Date.now()
  const key = request.socket.remoteAddress ?? 'unknown'
  let current = authRateLimits.get(key)
  if (!current || now - current.startedAt > 60_000) {
    current = { startedAt: now, count: 0 }
    authRateLimits.set(key, current)
  }
  current.count += 1
  return current.count > 20
}

async function authenticate(request) {
  const token = request.headers.authorization?.match(/^Bearer\s+(.+)$/i)?.[1]
  if (!token) return undefined
  if (!/^[A-Za-z0-9_-]{40,100}$/u.test(token)) return undefined
  const session = await (await getDatabase()).collection('sessions').findOne({
    accessHash: tokenHash(token),
    accessExpiresAt: { $gt: new Date() },
    expiresAt: { $gt: new Date() },
  })
  if (!session) return undefined
  return { ...session, accessHash: tokenHash(token) }
}

async function readBody(request) {
  let body = ''
  for await (const chunk of request) {
    body += chunk
    if (body.length > 16_384) throw new Error('request_too_large')
  }
  if (!body) return {}
  const value = JSON.parse(body)
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {}
}

async function hasAccepted(userId) {
  return Boolean(await (await getDatabase()).collection('legal_acceptances').findOne({
    userId,
    termsVersion,
    privacyVersion,
  }))
}

function redisPing() {
  const redisUrl = process.env.REDIS_URL
  if (!redisUrl) return Promise.resolve('not_configured')
  let url
  try {
    url = new URL(redisUrl)
  } catch {
    return Promise.resolve('unavailable')
  }
  if (!['redis:', 'rediss:'].includes(url.protocol)) return Promise.resolve('unavailable')
  return new Promise((resolve) => {
    const options = { host: url.hostname, port: Number(url.port || 6379), servername: url.hostname }
    const remoteHost = !['localhost', '127.0.0.1', '::1'].includes(url.hostname)
    const allowInsecureRemote = process.env.REDIS_ALLOW_INSECURE_REMOTE === 'true'
    const useTls = url.protocol === 'rediss:' || (remoteHost && !allowInsecureRemote)
    const socket = useTls ? connectTls(options) : createConnection(options)
    let stage = url.password ? 'auth' : 'ping'
    let buffer = ''
    const timeout = setTimeout(() => finish('unavailable'), 2500)
    function finish(result) {
      clearTimeout(timeout)
      socket.destroy()
      resolve(result)
    }
    function command(parts) {
      socket.write(`*${parts.length}\r\n${parts.map((part) => `$${Buffer.byteLength(part)}\r\n${part}\r\n`).join('')}`)
    }
    socket.on(useTls ? 'secureConnect' : 'connect', () => {
      if (url.password) {
        const username = decodeURIComponent(url.username || 'default')
        command(['AUTH', username, decodeURIComponent(url.password)])
      } else command(['PING'])
    })
    socket.on('data', (data) => {
      buffer += data.toString('utf8')
      if (!buffer.includes('\r\n')) return
      const line = buffer.slice(0, buffer.indexOf('\r\n'))
      if (line.startsWith('-')) return finish('unavailable')
      if (stage === 'auth' && line === '+OK') {
        stage = 'ping'
        buffer = ''
        command(['PING'])
      } else if (stage === 'ping' && line === '+PONG') finish('connected')
    })
    socket.on('error', () => finish('unavailable'))
  })
}

async function handleRequest(request, response) {
  try {
  if (request.method === 'OPTIONS') return send(response, 204, {})
  const url = new URL(request.url ?? '/', 'http://localhost')
  if (request.method === 'GET' && url.pathname === '/') {
    return send(response, 200, {
      status: 'ok',
      service: 'colinho-app-backend',
      health: '/health',
      documentation: '/docs',
      openapi: '/openapi.yaml',
    })
  }
  if (request.method === 'GET' && url.pathname === '/docs') {
    response.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'content-security-policy': "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; img-src 'self' data: https://cdn.jsdelivr.net",
    })
    response.end(`<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>colinho-app API · Swagger</title><link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.21.0/swagger-ui.css"></head><body><div id="swagger-ui"></div><script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.21.0/swagger-ui-bundle.js"></script><script>window.ui=SwaggerUIBundle({url:'/openapi.yaml',dom_id:'#swagger-ui',deepLinking:true,persistAuthorization:false,displayRequestDuration:true})</script></body></html>`)
    return
  }
  if (request.method === 'GET' && url.pathname === '/openapi.yaml') {
    const host = request.headers.host && /^[a-zA-Z0-9.:[\]-]+$/.test(request.headers.host)
      ? request.headers.host
      : `localhost:${port}`
    const localSpec = openapiSource.replace(
      /servers:\n  - url: [^\n]+\n    variables:\n(?:      [^\n]+\n        default: [^\n]+\n){2}/,
      `servers:\n  - url: http://${host}\n`,
    )
    response.writeHead(200, {
      'content-type': 'application/yaml; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'access-control-allow-origin': '*',
    })
    response.end(localSpec)
    return
  }
  if (request.method === 'GET' && url.pathname === '/health') {
    const redis = await redisPing()
    const mongodb = await mongoPing()
    return send(response, mongodb === 'connected' ? 200 : 503, {
      status: mongodb === 'connected' ? 'ok' : 'degraded',
      service: 'colinho-app-backend',
      mongodb,
      redis,
    })
  }

  if (request.method === 'POST' && url.pathname.startsWith('/v1/auth/')) {
    if (authRateLimited(request)) return send(response, 429, { error: 'too_many_requests' })
    try {
      const body = await readBody(request)
      if (url.pathname === '/v1/auth/register') {
        const name = normalizeName(body.name)
        const email = normalizeEmail(body.email)
        if (!name) return sendAuthError(response, 400, 'invalid_name', 'O nome deve ter de 2 a 80 caracteres.')
        if (!email) return sendAuthError(response, 400, 'invalid_email', 'Informe um e-mail válido.')
        const passwordIssue = passwordProblem(body.password)
        if (passwordIssue) return send(response, 400, passwordIssue)
        const users = (await getDatabase()).collection('users')
        if (await users.findOne({ email }))
          return sendAuthError(response, 409, 'email_already_registered', 'Já existe uma conta com este e-mail.')
        const salt = randomBytes(16)
        const passwordHash = await derivePassword(body.password, salt)
        const user = {
          _id: randomUUID(),
          name,
          email,
          passwordSalt: salt.toString('base64url'),
          passwordHash: passwordHash.toString('base64url'),
          createdAt: new Date().toISOString(),
        }
        try {
          await users.insertOne(user)
        } catch (error) {
          if (error?.code === 11000)
            return sendAuthError(response, 409, 'email_already_registered', 'Já existe uma conta com este e-mail.')
          throw error
        }
        return send(response, 201, { user: publicUser(user), ...await createTokens(user._id) })
      }
      if (url.pathname === '/v1/auth/login') {
        const email = normalizeEmail(body.email)
        if (!email) return sendAuthError(response, 400, 'invalid_email', 'Informe um e-mail válido.')
        const passwordIssue = passwordProblem(body.password)
        if (passwordIssue) return send(response, 400, passwordIssue)
        const user = await (await getDatabase()).collection('users').findOne({ email })
        const salt = user ? Buffer.from(user.passwordSalt, 'base64url') : DUMMY_SALT
        const expected = user ? Buffer.from(user.passwordHash, 'base64url') : Buffer.alloc(PASSWORD_LENGTH)
        const actual = await derivePassword(body.password, salt)
        const valid = Boolean(user) && expected.length === actual.length && timingSafeEqual(expected, actual)
        if (!valid)
          return sendAuthError(response, 401, 'invalid_credentials', 'E-mail ou senha incorretos.')
        return send(response, 200, { user: publicUser(user), ...await createTokens(user._id) })
      }
      if (url.pathname === '/v1/auth/refresh') {
        const oldToken = typeof body.refreshToken === 'string' ? body.refreshToken : ''
        const oldHash = tokenHash(oldToken)
        const sessions = (await getDatabase()).collection('sessions')
        const oldSession = await sessions.findOne({ refreshHash: oldHash, expiresAt: { $gt: new Date() } })
        if (!oldSession)
          return sendAuthError(response, 401, 'invalid_refresh_token', 'Sessão expirada. Entre novamente.')
        const user = await (await getDatabase()).collection('users').findOne({ _id: oldSession.userId })
        if (!user)
          return sendAuthError(response, 401, 'invalid_refresh_token', 'Sessão expirada. Entre novamente.')
        const accessToken = randomBytes(32).toString('base64url')
        const refreshToken = randomBytes(48).toString('base64url')
        const now = Date.now()
        const rotated = await sessions.findOneAndUpdate(
          { _id: oldSession._id, refreshHash: oldHash, expiresAt: { $gt: new Date(now) } },
          { $set: {
            accessHash: tokenHash(accessToken),
            refreshHash: tokenHash(refreshToken),
            accessExpiresAt: new Date(now + 15 * 60 * 1000),
            expiresAt: new Date(now + 30 * 24 * 60 * 60 * 1000),
          } },
          { returnDocument: 'after' },
        )
        if (!rotated)
          return sendAuthError(response, 401, 'invalid_refresh_token', 'Sessão expirada. Entre novamente.')
        return send(response, 200, { user: publicUser(user), accessToken, refreshToken, expiresIn: 15 * 60 })
      }
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error
      return send(response, 400, { error: 'invalid_request' })
    }
  }

  const session = await authenticate(request)
  if (!session) return send(response, 401, { error: 'unauthorized' })
  const userId = session.userId
  if (request.method === 'POST' && url.pathname === '/v1/auth/logout') {
    await (await getDatabase()).collection('sessions').deleteOne({ _id: session._id })
    return send(response, 204, {})
  }
  if (request.method === 'GET' && url.pathname === '/v1/me') {
    const user = await (await getDatabase()).collection('users').findOne({ _id: userId })
    return send(response, 200, {
      userId,
      name: user?.name,
      email: user?.email,
      legal: {
        required: { termsVersion, privacyVersion },
        accepted: await hasAccepted(userId),
      },
    })
  }
  if (request.method === 'GET' && url.pathname === '/v1/legal-documents') {
    const documents = (await getDatabase()).collection('legal_documents')
    const [terms, privacy] = await Promise.all([
      documents.findOne({ kind: 'terms', version: termsVersion }),
      documents.findOne({ kind: 'privacy', version: privacyVersion }),
    ])
    if (!terms || !privacy) return send(response, 503, { error: 'legal_documents_unavailable' })
    const present = ({ version, title, body, updatedAt }) => ({ version, title, body, updatedAt })
    return send(response, 200, { terms: present(terms), privacy: present(privacy) })
  }
  if (request.method === 'POST' && url.pathname === '/v1/legal-acceptances') {
    try {
      const body = await readBody(request)
      if (body.accepted !== true || body.termsVersion !== termsVersion || body.privacyVersion !== privacyVersion)
        return send(response, 409, { error: 'legal_versions_changed', required: { termsVersion, privacyVersion } })
      const legal = (await getDatabase()).collection('legal_acceptances')
      const accepted = {
        userId,
        termsVersion,
        privacyVersion,
        acceptedAt: new Date().toISOString(),
      }
      await legal.updateOne(
        { userId, termsVersion, privacyVersion },
        { $setOnInsert: accepted },
        { upsert: true },
      )
      return send(response, 201, await legal.findOne({ userId, termsVersion, privacyVersion }))
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error
      return send(response, 400, { error: 'invalid_request' })
    }
  }
  if (url.pathname === '/v1/families' && request.method === 'GET') {
    if (!await hasAccepted(userId)) return send(response, 403, { error: 'legal_acceptance_required', required: { termsVersion, privacyVersion } })
    const items = await (await getDatabase()).collection('families').find({ ownerUserId: userId }).sort({ createdAt: 1 }).toArray()
    return send(response, 200, { items: items.map(({ _id, ownerUserId, ...family }) => ({ id: _id, ...family })) })
  }
  if (url.pathname === '/v1/families' && request.method === 'POST') {
    if (!await hasAccepted(userId)) return send(response, 403, { error: 'legal_acceptance_required', required: { termsVersion, privacyVersion } })
    try {
      const body = await readBody(request)
      const name = typeof body.name === 'string' ? body.name.trim().replace(/\s+/g, ' ') : ''
      if (name.length < 2 || name.length > 80) return send(response, 400, { error: 'invalid_family_name' })
      const family = { _id: randomUUID(), ownerUserId: userId, name, createdAt: new Date().toISOString(), role: 'owner' }
      await (await getDatabase()).collection('families').insertOne(family)
      const responseFamily = { id: family._id, name, createdAt: family.createdAt, role: family.role }
      return send(response, 201, { family: responseFamily })
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error
      return send(response, 400, { error: 'invalid_request' })
    }
  }
  return send(response, 404, { error: 'not_found' })
  } catch (error) {
    console.error(`Request failed: ${error instanceof Error ? error.name : 'unknown error'}`)
    return send(response, 503, {
      error: 'database_unavailable',
      message: 'Banco de dados indisponível. Confira MONGODB_URI e a conexão de rede.',
    })
  }
}

const server = createServer((request, response) => { void handleRequest(request, response) })

server.listen(port, '0.0.0.0', () => {
  console.log(`Colinho local API listening on port ${port}`)
})
