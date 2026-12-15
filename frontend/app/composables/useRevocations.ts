import type { RevokeEvent } from '~/types/api'

type RevokeHandler = (event: RevokeEvent) => void

function isRevokeEvent(value: unknown): value is RevokeEvent {
  if (typeof value !== 'object' || value === null) return false
  const candidate = value as { type?: unknown; scope?: unknown; id?: unknown }
  return (
    candidate.type === 'revoke' &&
    typeof candidate.scope === 'string' &&
    typeof candidate.id === 'string'
  )
}

/**
 * Live revocation channel (`GET /api/v1/events/revocations`).
 *
 * SSR-safe: the socket is only opened in the browser. The session token is passed as a
 * query parameter because browsers cannot set headers on a WS handshake.
 */
export function useRevocations() {
  const lastEvent = useState<RevokeEvent | null>('cryptic:lastRevoke', () => null)
  const connected = useState<boolean>('cryptic:revokeConnected', () => false)

  const handlers = new Set<RevokeHandler>()
  let socket: WebSocket | null = null
  let activeToken: string | null = null
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null
  let manualClose = false

  function clearReconnect(): void {
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer)
      reconnectTimer = null
    }
  }

  function open(): void {
    if (!import.meta.client || !activeToken) return

    const url = `${wsBase()}/api/v1/events/revocations?token=${encodeURIComponent(activeToken)}`
    const ws = new WebSocket(url)
    socket = ws

    ws.onopen = () => {
      connected.value = true
    }

    ws.onmessage = (message: MessageEvent<string>) => {
      let parsed: unknown
      try {
        parsed = JSON.parse(message.data)
      } catch {
        return
      }
      if (!isRevokeEvent(parsed)) return

      lastEvent.value = parsed
      for (const handler of handlers) handler(parsed)
    }

    ws.onclose = () => {
      connected.value = false
      socket = null
      if (manualClose || !activeToken) return
      clearReconnect()
      reconnectTimer = setTimeout(open, 3000)
    }

    ws.onerror = () => {
      // `onclose` follows and owns the reconnect policy.
      ws.close()
    }
  }

  function connect(token: string): void {
    if (!import.meta.client) return
    if (socket && activeToken === token) return

    disconnect()
    manualClose = false
    activeToken = token
    open()
  }

  function disconnect(): void {
    manualClose = true
    activeToken = null
    clearReconnect()
    connected.value = false

    if (socket) {
      socket.onclose = null
      socket.onerror = null
      socket.onmessage = null
      socket.close()
      socket = null
    }
  }

  /** Registers a revoke callback; returns an unsubscribe function. */
  function onRevoke(cb: RevokeHandler): () => void {
    handlers.add(cb)
    return () => {
      handlers.delete(cb)
    }
  }

  return { connect, disconnect, onRevoke, lastEvent, connected }
}
