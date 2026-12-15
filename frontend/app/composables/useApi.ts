import type { ApiError, ApiErrorBody } from '~/types/api'

export interface ApiFetchOptions extends Omit<RequestInit, 'body'> {
  body?: unknown
  query?: Record<string, string | number | boolean | undefined | null>
  /** Skip Authorization header (e.g. login/setup endpoints). */
  anonymous?: boolean
}

const TOKEN_COOKIE = 'cryptic_session'

function readToken(): string | null {
  // useCookie is SSR-safe and works in both server and client contexts.
  const cookie = useCookie<string | null>(TOKEN_COOKIE)
  return cookie.value ?? null
}

function buildUrl(base: string, path: string, query?: ApiFetchOptions['query']): string {
  const normalizedBase = base.replace(/\/+$/, '')
  const normalizedPath = path.startsWith('/') ? path : `/${path}`
  let url = `${normalizedBase}${normalizedPath}`

  if (query) {
    const params = new URLSearchParams()
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== null) params.append(key, String(value))
    }
    const qs = params.toString()
    if (qs) url += `?${qs}`
  }

  return url
}

function isApiErrorBody(value: unknown): value is ApiErrorBody {
  if (typeof value !== 'object' || value === null) return false
  const candidate = (value as { error?: unknown }).error
  return (
    typeof candidate === 'object' &&
    candidate !== null &&
    typeof (candidate as { code?: unknown }).code === 'string' &&
    typeof (candidate as { message?: unknown }).message === 'string'
  )
}

function toApiError(status: number, payload: unknown): ApiError {
  if (isApiErrorBody(payload)) {
    return {
      code: payload.error.code,
      message: payload.error.message,
      status,
      details: payload.error.details,
    }
  }

  return {
    code: status === 0 ? 'NETWORK_ERROR' : `HTTP_${status}`,
    message:
      status === 0
        ? 'Sunucuya ulaşılamadı. Bağlantınızı kontrol edin.'
        : `Beklenmeyen sunucu yanıtı (HTTP ${status}).`,
    status,
  }
}

/**
 * Typed fetch wrapper. SSR-safe: reads the session cookie on the server too.
 */
export async function apiFetch<T>(path: string, opts: ApiFetchOptions = {}): Promise<T> {
  const config = useRuntimeConfig()
  const base = config.public.apiBase as string

  const { body, query, anonymous, headers: rawHeaders, ...init } = opts
  const headers = new Headers(rawHeaders)

  if (!headers.has('Accept')) headers.set('Accept', 'application/json')
  if (body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  if (!anonymous) {
    const token = readToken()
    if (token) headers.set('Authorization', `Bearer ${token}`)
  }

  let response: Response
  try {
    response = await fetch(buildUrl(base, path, query), {
      ...init,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    const networkError: ApiError = toApiError(0, null)
    throw networkError
  }

  if (response.status === 204) {
    return undefined as T
  }

  const text = await response.text()
  let payload: unknown = null
  if (text) {
    try {
      payload = JSON.parse(text)
    } catch {
      payload = null
    }
  }

  if (!response.ok) {
    throw toApiError(response.status, payload)
  }

  return payload as T
}

export function get<T>(path: string, opts: ApiFetchOptions = {}): Promise<T> {
  return apiFetch<T>(path, { ...opts, method: 'GET' })
}

export function post<T>(path: string, body?: unknown, opts: ApiFetchOptions = {}): Promise<T> {
  return apiFetch<T>(path, { ...opts, method: 'POST', body })
}

export function put<T>(path: string, body?: unknown, opts: ApiFetchOptions = {}): Promise<T> {
  return apiFetch<T>(path, { ...opts, method: 'PUT', body })
}

export function del<T>(path: string, opts: ApiFetchOptions = {}): Promise<T> {
  return apiFetch<T>(path, { ...opts, method: 'DELETE' })
}

/**
 * WebSocket base derived from the HTTP API base (http -> ws, https -> wss).
 * Browsers cannot set headers on a WS handshake, so the token travels as a query param.
 */
export function wsBase(): string {
  const config = useRuntimeConfig()
  const base = String(config.public.apiBase ?? '')
  return base.replace(/^http/i, 'ws').replace(/\/+$/, '')
}

/** Narrows an unknown thrown value to a display-safe message. */
export function apiErrorMessage(err: unknown, fallback: string): string {
  if (typeof err === 'object' && err !== null) {
    const candidate = err as { message?: unknown }
    if (typeof candidate.message === 'string' && candidate.message.length > 0) {
      return candidate.message
    }
  }
  return fallback
}

/** Narrows an unknown thrown value to an API error code, if present. */
export function apiErrorCode(err: unknown): string | null {
  if (typeof err === 'object' && err !== null) {
    const candidate = err as { code?: unknown }
    if (typeof candidate.code === 'string') return candidate.code
  }
  return null
}

export function useApi() {
  return { apiFetch, get, post, put, del, wsBase, apiErrorMessage, apiErrorCode }
}
