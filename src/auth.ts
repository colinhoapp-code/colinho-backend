import {
  createHash,
  randomBytes,
  randomUUID,
  scrypt as scryptCallback,
  timingSafeEqual,
} from 'node:crypto'
import {
  DynamoDBDocumentClient,
  GetCommand,
  TransactWriteCommand,
} from '@aws-sdk/lib-dynamodb'

const ACCESS_TTL_SECONDS = 15 * 60
const REFRESH_TTL_SECONDS = 30 * 24 * 60 * 60
const PASSWORD_LENGTH = 64
const SCRYPT_OPTIONS = { N: 32_768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }
const DUMMY_SALT = Buffer.from('colinho-auth-dummy-salt-v1')

export class AuthError extends Error {
  constructor(
    readonly statusCode: number,
    readonly code: string,
    message?: string,
  ) {
    super(message ?? code)
  }
}

export type PublicUser = { id: string; name: string; email: string }
export type TokenPair = {
  user: PublicUser
  accessToken: string
  refreshToken: string
  expiresIn: number
}

type UserRecord = {
  PK: string
  SK: 'PROFILE'
  entityType: 'User'
  userId: string
  name: string
  email: string
  passwordSalt: string
  passwordHash: string
  passwordScheme: 'scrypt-v1'
  createdAt: string
}

type SessionRecord = {
  PK: string
  SK: 'SESSION'
  entityType: 'AccessSession' | 'RefreshSession'
  userId: string
  sessionId: string
  expiresAt: number
  accessHash?: string
  refreshHash?: string
}

const tokenHash = (token: string) => createHash('sha256').update(token).digest('hex')
const emailHash = (email: string) => createHash('sha256').update(email).digest('hex')
const accessKey = (hash: string) => ({ PK: `ACCESS#${hash}`, SK: 'SESSION' as const })
const refreshKey = (hash: string) => ({ PK: `REFRESH#${hash}`, SK: 'SESSION' as const })

function normalizeEmail(value: unknown): string {
  if (typeof value !== 'string') throw new AuthError(400, 'invalid_email', 'Informe um e-mail válido.')
  const email = value.trim().toLowerCase()
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/u.test(email))
    throw new AuthError(400, 'invalid_email', 'Informe um e-mail válido.')
  return email
}

function normalizeName(value: unknown): string {
  if (typeof value !== 'string') throw new AuthError(400, 'invalid_name', 'Informe seu nome.')
  const name = value.trim().replace(/\s+/gu, ' ')
  if (name.length < 2 || name.length > 80 || /[\u0000-\u001f\u007f]/u.test(name))
    throw new AuthError(400, 'invalid_name', 'O nome deve ter de 2 a 80 caracteres.')
  return name
}

function validatePassword(value: unknown): asserts value is string {
  if (typeof value !== 'string' || value.length === 0)
    throw new AuthError(400, 'invalid_password', 'Informe uma senha.')
  if (value.length < 8)
    throw new AuthError(400, 'password_too_short', 'A senha precisa ter pelo menos 8 caracteres.')
  if (value.length > 128)
    throw new AuthError(400, 'password_too_long', 'A senha pode ter no máximo 128 caracteres.')
  if (!/^[\x21-\x7e]+$/u.test(value))
    throw new AuthError(
      400,
      'password_invalid_characters',
      'Use letras, números e símbolos comuns, sem espaços, acentos ou emojis.',
    )
}

async function derivePassword(password: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scryptCallback(password, salt, PASSWORD_LENGTH, SCRYPT_OPTIONS, (error, derived) => {
      if (error) reject(error)
      else resolve(derived)
    })
  })
}

async function verifyPassword(password: string, user?: UserRecord): Promise<boolean> {
  const salt = user ? Buffer.from(user.passwordSalt, 'base64url') : DUMMY_SALT
  const expected = user ? Buffer.from(user.passwordHash, 'base64url') : Buffer.alloc(PASSWORD_LENGTH)
  const actual = await derivePassword(password, salt)
  return Boolean(user) && expected.length === actual.length && timingSafeEqual(expected, actual)
}

function makeTokens() {
  const accessToken = randomBytes(32).toString('base64url')
  const refreshToken = randomBytes(48).toString('base64url')
  return {
    accessToken,
    refreshToken,
    accessHash: tokenHash(accessToken),
    refreshHash: tokenHash(refreshToken),
  }
}

function publicUser(user: UserRecord): PublicUser {
  return { id: user.userId, name: user.name, email: user.email }
}

async function createSession(
  client: DynamoDBDocumentClient,
  tableName: string,
  user: UserRecord,
): Promise<TokenPair> {
  const { accessToken, refreshToken, accessHash, refreshHash } = makeTokens()
  const sessionId = randomUUID()
  const now = Math.floor(Date.now() / 1000)
  const access: SessionRecord = {
    ...accessKey(accessHash),
    entityType: 'AccessSession',
    userId: user.userId,
    sessionId,
    expiresAt: now + ACCESS_TTL_SECONDS,
    refreshHash,
  }
  const refresh: SessionRecord = {
    ...refreshKey(refreshHash),
    entityType: 'RefreshSession',
    userId: user.userId,
    sessionId,
    expiresAt: now + REFRESH_TTL_SECONDS,
    accessHash,
  }
  await client.send(
    new TransactWriteCommand({
      TransactItems: [
        { Put: { TableName: tableName, Item: access, ConditionExpression: 'attribute_not_exists(PK)' } },
        { Put: { TableName: tableName, Item: refresh, ConditionExpression: 'attribute_not_exists(PK)' } },
      ],
    }),
  )
  return { user: publicUser(user), accessToken, refreshToken, expiresIn: ACCESS_TTL_SECONDS }
}

export async function register(
  client: DynamoDBDocumentClient,
  tableName: string,
  input: Record<string, unknown>,
): Promise<TokenPair> {
  const name = normalizeName(input.name)
  const email = normalizeEmail(input.email)
  const password = input.password
  validatePassword(password)
  const userId = randomUUID()
  const salt = randomBytes(16)
  const passwordHash = await derivePassword(password, salt)
  const user: UserRecord = {
    PK: `USER#${userId}`,
    SK: 'PROFILE',
    entityType: 'User',
    userId,
    name,
    email,
    passwordSalt: salt.toString('base64url'),
    passwordHash: passwordHash.toString('base64url'),
    passwordScheme: 'scrypt-v1',
    createdAt: new Date().toISOString(),
  }
  const { accessToken, refreshToken, accessHash, refreshHash } = makeTokens()
  const sessionId = randomUUID()
  const now = Math.floor(Date.now() / 1000)
  const access: SessionRecord = {
    ...accessKey(accessHash),
    entityType: 'AccessSession',
    userId,
    sessionId,
    expiresAt: now + ACCESS_TTL_SECONDS,
    refreshHash,
  }
  const refresh: SessionRecord = {
    ...refreshKey(refreshHash),
    entityType: 'RefreshSession',
    userId,
    sessionId,
    expiresAt: now + REFRESH_TTL_SECONDS,
    accessHash,
  }

  try {
    await client.send(
      new TransactWriteCommand({
        TransactItems: [
          {
            Put: {
              TableName: tableName,
              Item: user,
              ConditionExpression: 'attribute_not_exists(PK)',
            },
          },
          {
            Put: {
              TableName: tableName,
              Item: {
                PK: `EMAIL#${emailHash(email)}`,
                SK: 'ACCOUNT',
                entityType: 'EmailIndex',
                userId,
              },
              ConditionExpression: 'attribute_not_exists(PK)',
            },
          },
          { Put: { TableName: tableName, Item: access, ConditionExpression: 'attribute_not_exists(PK)' } },
          { Put: { TableName: tableName, Item: refresh, ConditionExpression: 'attribute_not_exists(PK)' } },
        ],
      }),
    )
  } catch (error) {
    if (error instanceof Error && error.name === 'TransactionCanceledException')
      throw new AuthError(409, 'email_already_registered', 'Já existe uma conta com este e-mail.')
    throw error
  }
  return { user: publicUser(user), accessToken, refreshToken, expiresIn: ACCESS_TTL_SECONDS }
}

export async function login(
  client: DynamoDBDocumentClient,
  tableName: string,
  input: Record<string, unknown>,
): Promise<TokenPair> {
  const email = normalizeEmail(input.email)
  const password = input.password
  validatePassword(password)
  const account = await client.send(
    new GetCommand({
      TableName: tableName,
      Key: { PK: `EMAIL#${emailHash(email)}`, SK: 'ACCOUNT' },
      ConsistentRead: true,
    }),
  )
  let user: UserRecord | undefined
  if (typeof account.Item?.userId === 'string') {
    const result = await client.send(
      new GetCommand({
        TableName: tableName,
        Key: { PK: `USER#${account.Item.userId}`, SK: 'PROFILE' },
        ConsistentRead: true,
      }),
    )
    user = result.Item as UserRecord | undefined
  }
  if (!(await verifyPassword(password, user)))
    throw new AuthError(401, 'invalid_credentials', 'E-mail ou senha incorretos.')
  return createSession(client, tableName, user!)
}

export async function authenticateAccessToken(
  client: DynamoDBDocumentClient,
  tableName: string,
  authorization: string | undefined,
): Promise<{ userId: string; accessHash: string; refreshHash?: string } | undefined> {
  const token = authorization?.match(/^Bearer\s+([A-Za-z0-9_-]{40,100})$/iu)?.[1]
  if (!token) return undefined
  const accessHash = tokenHash(token)
  const result = await client.send(
    new GetCommand({ TableName: tableName, Key: accessKey(accessHash), ConsistentRead: true }),
  )
  const session = result.Item as SessionRecord | undefined
  if (
    session?.entityType !== 'AccessSession' ||
    typeof session.userId !== 'string' ||
    typeof session.expiresAt !== 'number' ||
    session.expiresAt <= Math.floor(Date.now() / 1000)
  )
    return undefined
  return { userId: session.userId, accessHash, refreshHash: session.refreshHash }
}

export async function refreshSession(
  client: DynamoDBDocumentClient,
  tableName: string,
  value: unknown,
): Promise<TokenPair> {
  if (typeof value !== 'string' || value.length < 50 || value.length > 200)
    throw new AuthError(401, 'invalid_refresh_token', 'Sessão expirada. Entre novamente.')
  const oldRefreshHash = tokenHash(value)
  const result = await client.send(
    new GetCommand({ TableName: tableName, Key: refreshKey(oldRefreshHash), ConsistentRead: true }),
  )
  const oldSession = result.Item as SessionRecord | undefined
  if (
    oldSession?.entityType !== 'RefreshSession' ||
    typeof oldSession.userId !== 'string' ||
    typeof oldSession.expiresAt !== 'number' ||
    oldSession.expiresAt <= Math.floor(Date.now() / 1000)
  )
    throw new AuthError(401, 'invalid_refresh_token', 'Sessão expirada. Entre novamente.')

  const userResult = await client.send(
    new GetCommand({
      TableName: tableName,
      Key: { PK: `USER#${oldSession.userId}`, SK: 'PROFILE' },
      ConsistentRead: true,
    }),
  )
  const user = userResult.Item as UserRecord | undefined
  if (!user) throw new AuthError(401, 'invalid_refresh_token', 'Sessão expirada. Entre novamente.')

  const { accessToken, refreshToken, accessHash, refreshHash } = makeTokens()
  const sessionId = randomUUID()
  const now = Math.floor(Date.now() / 1000)
  const access: SessionRecord = {
    ...accessKey(accessHash),
    entityType: 'AccessSession',
    userId: user.userId,
    sessionId,
    expiresAt: now + ACCESS_TTL_SECONDS,
    refreshHash,
  }
  const refresh: SessionRecord = {
    ...refreshKey(refreshHash),
    entityType: 'RefreshSession',
    userId: user.userId,
    sessionId,
    expiresAt: now + REFRESH_TTL_SECONDS,
    accessHash,
  }
  try {
    await client.send(
      new TransactWriteCommand({
        TransactItems: [
          {
            Delete: {
              TableName: tableName,
              Key: refreshKey(oldRefreshHash),
              ConditionExpression: 'attribute_exists(PK) AND expiresAt > :now',
              ExpressionAttributeValues: { ':now': now },
            },
          },
          ...(oldSession.accessHash
            ? [{ Delete: { TableName: tableName, Key: accessKey(oldSession.accessHash) } }]
            : []),
          { Put: { TableName: tableName, Item: access, ConditionExpression: 'attribute_not_exists(PK)' } },
          { Put: { TableName: tableName, Item: refresh, ConditionExpression: 'attribute_not_exists(PK)' } },
        ],
      }),
    )
  } catch {
    throw new AuthError(401, 'invalid_refresh_token', 'Sessão expirada. Entre novamente.')
  }
  return { user: publicUser(user), accessToken, refreshToken, expiresIn: ACCESS_TTL_SECONDS }
}

export async function logoutSession(
  client: DynamoDBDocumentClient,
  tableName: string,
  session: { accessHash: string; refreshHash?: string },
): Promise<void> {
  await client.send(
    new TransactWriteCommand({
      TransactItems: [
        { Delete: { TableName: tableName, Key: accessKey(session.accessHash) } },
        ...(session.refreshHash
          ? [{ Delete: { TableName: tableName, Key: refreshKey(session.refreshHash) } }]
          : []),
      ],
    }),
  )
}
