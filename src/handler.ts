import { randomUUID } from 'node:crypto'
import type { APIGatewayProxyEventV2, APIGatewayProxyStructuredResultV2 } from 'aws-lambda'
import { DynamoDBClient } from '@aws-sdk/client-dynamodb'
import {
  DynamoDBDocumentClient,
  GetCommand,
  QueryCommand,
  TransactWriteCommand,
  UpdateCommand,
} from '@aws-sdk/lib-dynamodb'
import {
  AuthError,
  authenticateAccessToken,
  login,
  logoutSession,
  refreshSession,
  register,
} from './auth'

const tableName = process.env.TABLE_NAME
const termsVersion = process.env.TERMS_VERSION
const privacyVersion = process.env.PRIVACY_VERSION
const allowedOrigins = new Set(
  (process.env.ALLOWED_ORIGINS ?? '')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean),
)

const documentClient = DynamoDBDocumentClient.from(new DynamoDBClient({}), {
  marshallOptions: { removeUndefinedValues: true },
})

type ApiResult = APIGatewayProxyStructuredResultV2
type Family = {
  id: string
  name: string
  createdAt: string
  role: 'owner'
}

function response(
  event: APIGatewayProxyEventV2,
  statusCode: number,
  body: unknown,
): ApiResult {
  const origin = event.headers.origin ?? event.headers.Origin
  const headers: Record<string, string> = {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    vary: 'origin',
  }
  if (origin && allowedOrigins.has(origin)) {
    headers['access-control-allow-origin'] = origin
    headers['access-control-allow-headers'] = 'authorization,content-type'
    headers['access-control-allow-methods'] = 'GET,POST,OPTIONS'
  }
  return { statusCode, headers, body: JSON.stringify(body) }
}

function parseBody(event: APIGatewayProxyEventV2): Record<string, unknown> | undefined {
  if (!event.body) return undefined
  try {
    const raw = event.isBase64Encoded
      ? Buffer.from(event.body, 'base64').toString('utf8')
      : event.body
    const value: unknown = JSON.parse(raw)
    return value && typeof value === 'object' && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : undefined
  } catch {
    return undefined
  }
}

function currentVersionsReady(): boolean {
  return Boolean(tableName && termsVersion && privacyVersion)
}

function currentLegalKey(userId: string) {
  return { PK: `USER#${userId}`, SK: `LEGAL#${termsVersion}#${privacyVersion}` }
}

async function hasCurrentAcceptance(userId: string): Promise<boolean> {
  if (!tableName || !currentVersionsReady()) return false
  const result = await documentClient.send(
    new GetCommand({ TableName: tableName, Key: currentLegalKey(userId), ConsistentRead: true }),
  )
  return result.Item?.acceptedAt !== undefined
}

async function requireCurrentAcceptance(
  event: APIGatewayProxyEventV2,
  userId: string,
): Promise<ApiResult | undefined> {
  if (!currentVersionsReady())
    return response(event, 503, { error: 'service_not_configured', requestId: event.requestContext.requestId })
  if (!(await hasCurrentAcceptance(userId)))
    return response(event, 403, {
      error: 'legal_acceptance_required',
      required: { termsVersion, privacyVersion },
    })
  return undefined
}

function cleanFamilyName(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const name = value.trim().replace(/\s+/g, ' ')
  if (name.length < 2 || name.length > 80) return undefined
  if (/[\u0000-\u001f\u007f]/u.test(name)) return undefined
  return name
}

async function acceptLegalVersions(
  event: APIGatewayProxyEventV2,
  userId: string,
): Promise<ApiResult> {
  if (!currentVersionsReady())
    return response(event, 503, { error: 'service_not_configured', requestId: event.requestContext.requestId })
  const body = parseBody(event)
  if (
    body?.termsVersion !== termsVersion ||
    body?.privacyVersion !== privacyVersion ||
    body?.accepted !== true
  )
    return response(event, 409, {
      error: 'legal_versions_changed',
      required: { termsVersion, privacyVersion },
    })

  const acceptedAt = new Date().toISOString()
  const result = await documentClient.send(
    new UpdateCommand({
      TableName: tableName,
      Key: currentLegalKey(userId),
      UpdateExpression: 'SET entityType = :entityType, termsVersion = :termsVersion, privacyVersion = :privacyVersion, acceptedAt = if_not_exists(acceptedAt, :acceptedAt)',
      ExpressionAttributeValues: {
        ':entityType': 'LegalAcceptance',
        ':termsVersion': termsVersion,
        ':privacyVersion': privacyVersion,
        ':acceptedAt': acceptedAt,
      },
      ReturnValues: 'ALL_NEW',
    }),
  )
  return response(event, 201, {
    termsVersion,
    privacyVersion,
    acceptedAt: result.Attributes?.acceptedAt ?? acceptedAt,
  })
}

async function createFamily(
  event: APIGatewayProxyEventV2,
  userId: string,
): Promise<ApiResult> {
  const blocked = await requireCurrentAcceptance(event, userId)
  if (blocked) return blocked

  const name = cleanFamilyName(parseBody(event)?.name)
  if (!name) return response(event, 400, { error: 'invalid_family_name' })
  if (!tableName) return response(event, 503, { error: 'service_not_configured' })

  const id = randomUUID()
  const createdAt = new Date().toISOString()
  const family: Family = { id, name, createdAt, role: 'owner' }
  await documentClient.send(
    new TransactWriteCommand({
      TransactItems: [
        {
          Put: {
            TableName: tableName,
            Item: {
              PK: `FAMILY#${id}`,
              SK: 'META',
              entityType: 'Family',
              familyId: id,
              name,
              createdAt,
              createdBy: userId,
            },
            ConditionExpression: 'attribute_not_exists(PK)',
          },
        },
        {
          Put: {
            TableName: tableName,
            Item: {
              PK: `FAMILY#${id}`,
              SK: `MEMBER#${userId}`,
              entityType: 'FamilyMember',
              familyId: id,
              userId,
              role: 'owner',
              state: 'active',
              createdAt,
              GSI1PK: `USER#${userId}`,
              GSI1SK: `FAMILY#${id}`,
            },
            ConditionExpression: 'attribute_not_exists(PK)',
          },
        },
      ],
    }),
  )
  return response(event, 201, { family })
}

async function listFamilies(
  event: APIGatewayProxyEventV2,
  userId: string,
): Promise<ApiResult> {
  const blocked = await requireCurrentAcceptance(event, userId)
  if (blocked) return blocked
  if (!tableName) return response(event, 503, { error: 'service_not_configured' })

  const memberships = await documentClient.send(
    new QueryCommand({
      TableName: tableName,
      IndexName: 'GSI1',
      KeyConditionExpression: 'GSI1PK = :userId AND begins_with(GSI1SK, :familyPrefix)',
      ExpressionAttributeValues: {
        ':userId': `USER#${userId}`,
        ':familyPrefix': 'FAMILY#',
      },
      ProjectionExpression: 'familyId, #role',
      ExpressionAttributeNames: { '#role': 'role' },
      Limit: 100,
    }),
  )

  const items = await Promise.all(
    (memberships.Items ?? []).map(async (membership) => {
      if (typeof membership.familyId !== 'string') return undefined
      const currentMembership = await documentClient.send(
        new GetCommand({
          TableName: tableName,
          Key: {
            PK: `FAMILY#${membership.familyId}`,
            SK: `MEMBER#${userId}`,
          },
          ConsistentRead: true,
          ProjectionExpression: '#state, #role',
          ExpressionAttributeNames: { '#state': 'state', '#role': 'role' },
        }),
      )
      if (currentMembership.Item?.state !== 'active') return undefined
      const result = await documentClient.send(
        new GetCommand({
          TableName: tableName,
          Key: { PK: `FAMILY#${membership.familyId}`, SK: 'META' },
          ProjectionExpression: 'familyId, #name, createdAt',
          ExpressionAttributeNames: { '#name': 'name' },
        }),
      )
      if (!result.Item) return undefined
      return {
        id: result.Item.familyId,
        name: result.Item.name,
        createdAt: result.Item.createdAt,
        role: currentMembership.Item.role,
      }
    }),
  )
  return response(event, 200, { items: items.filter(Boolean) })
}

export async function handler(event: APIGatewayProxyEventV2): Promise<ApiResult> {
  try {
    if (event.routeKey === 'GET /health')
      return response(event, 200, { status: 'ok', service: 'colinho-backend' })

    const authBody = parseBody(event)
    if (event.routeKey === 'POST /v1/auth/register') {
      if (!tableName) return response(event, 503, { error: 'service_not_configured' })
      const tokens = await register(documentClient, tableName, authBody ?? {})
      return response(event, 201, tokens)
    }
    if (event.routeKey === 'POST /v1/auth/login') {
      if (!tableName) return response(event, 503, { error: 'service_not_configured' })
      const tokens = await login(documentClient, tableName, authBody ?? {})
      return response(event, 200, tokens)
    }
    if (event.routeKey === 'POST /v1/auth/refresh') {
      if (!tableName) return response(event, 503, { error: 'service_not_configured' })
      const tokens = await refreshSession(documentClient, tableName, authBody?.refreshToken)
      return response(event, 200, tokens)
    }

    if (!tableName) return response(event, 503, { error: 'service_not_configured' })
    const session = await authenticateAccessToken(
      documentClient,
      tableName,
      event.headers.authorization ?? event.headers.Authorization,
    )
    if (!session) return response(event, 401, { error: 'unauthorized' })
    const userId = session.userId

    if (event.routeKey === 'POST /v1/auth/logout') {
      await logoutSession(documentClient, tableName, session)
      return response(event, 204, {})
    }

    switch (event.routeKey) {
      case 'GET /v1/me':
        {
          const userResult = await documentClient.send(
            new GetCommand({
              TableName: tableName,
              Key: { PK: `USER#${userId}`, SK: 'PROFILE' },
              ProjectionExpression: 'userId, #name, email',
              ExpressionAttributeNames: { '#name': 'name' },
              ConsistentRead: true,
            }),
          )
        return response(event, 200, {
          userId,
          name: userResult.Item?.name,
          email: userResult.Item?.email,
          legal: {
            required: { termsVersion, privacyVersion },
            accepted: currentVersionsReady() ? await hasCurrentAcceptance(userId) : false,
          },
        })
        }
      case 'POST /v1/legal-acceptances':
        return await acceptLegalVersions(event, userId)
      case 'POST /v1/families':
        return await createFamily(event, userId)
      case 'GET /v1/families':
        return await listFamilies(event, userId)
      default:
        return response(event, 404, { error: 'not_found' })
    }
  } catch (error) {
    if (error instanceof AuthError)
      return response(event, error.statusCode, { error: error.code, message: error.message })
    console.error('request_failed', {
      requestId: event.requestContext.requestId,
      errorType: error instanceof Error ? error.name : 'UnknownError',
    })
    return response(event, 500, {
      error: 'internal_error',
      requestId: event.requestContext.requestId,
    })
  }
}
