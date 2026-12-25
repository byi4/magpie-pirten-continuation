/** Local transport companion for the Magpie history-folding middleware.
 * Adapted from the pseudo-session relay design in dsh-passthrough-compact (MIT).
 * No prompts, responses, credentials or original session identifiers are stored.
 */
import http from 'node:http'
import { createHash, randomUUID } from 'node:crypto'
import { chmodSync, closeSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { homedir } from 'node:os'
import { Readable } from 'node:stream'
import { pipeline } from 'node:stream/promises'

export const SESSION_HEADERS = Object.freeze([
  'session_id', 'session-id', 'x-session-id', 'x-session-affinity',
  'thread-id', 'x-deepseek-harness-session-id', 'x-opencode-session', 'x-client-request-id',
])
const HOP_HEADERS = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'host', 'content-length'])
const MAX_SESSIONS = 1024
const MAX_INFLIGHT = 32
const LIMIT_100_RE = /本会话累计调用已达\s*100\s*次上限|当前会话已达\s*100\s*轮上限/
const object = value => Boolean(value && typeof value === 'object' && !Array.isArray(value))
const fail = (status, message) => Object.assign(new Error(message), { status })
const nonempty = value => typeof value === 'string' && value.trim().length > 0

function normalizedOptions(raw) {
  let upstream
  try { upstream = new URL(raw.upstreamBase) } catch { throw new Error('upstreamBase must be an absolute http(s) URL') }
  if (!['http:', 'https:'].includes(upstream.protocol) || upstream.username || upstream.password || upstream.search || upstream.hash) {
    throw new Error('upstreamBase must use http(s) without credentials, query or fragment')
  }
  const integer = (name, fallback, min, max = Number.MAX_SAFE_INTEGER) => {
    const n = raw[name] === undefined ? fallback : Number(raw[name])
    if (!Number.isSafeInteger(n) || n < min || n > max) throw new Error(`${name} is outside its supported range`)
    return n
  }
  let basePath = upstream.pathname.replace(/\/+$/, '')
  if (basePath.endsWith('/responses')) basePath = basePath.slice(0, -'/responses'.length)
  upstream.pathname = `${basePath || '/v1'}/responses`
  const rawStateFile = raw.stateFile === undefined
    ? join(homedir(), '.config', 'magpie', 'pirten-continuation', 'sessions.json')
    : raw.stateFile
  if (typeof rawStateFile !== 'string' || !rawStateFile.trim()) {
    throw new Error('stateFile must be a non-empty path')
  }
  return {
    target: upstream.href,
    port: integer('port', 18886, 0, 65535),
    rotateEvery: integer('rotateEvery', 90, 1, 99),
    timeoutMs: integer('timeoutMs', 300000, 1),
    maxBodyBytes: integer('maxBodyBytes', 64 * 1024 * 1024, 1),
    maxInflight: integer('maxInflight', MAX_INFLIGHT, 1, 1024),
    stateFile: resolve(rawStateFile),
  }
}

function validateState(state) {
  if (!object(state) || state.version !== 1 || !object(state.sessions)) throw new Error('invalid relay state')
  for (const [key, row] of Object.entries(state.sessions)) {
    if (!/^[a-f0-9]{64}$/.test(key) || !object(row) || !/^[a-f0-9-]{36}$/.test(row.alias)
      || !Number.isSafeInteger(row.count) || row.count < 0 || Object.keys(row).some(k => !['alias', 'count'].includes(k))) {
      throw new Error('invalid relay session state')
    }
  }
  return state
}

function atomicSave(file, state) {
  const temp = `${file}.${process.pid}.${randomUUID()}.tmp`
  let fd
  try {
    fd = openSync(temp, 'wx', 0o600)
    writeFileSync(fd, JSON.stringify(state), 'utf8')
    fsyncSync(fd)
    closeSync(fd)
    fd = undefined
    renameSync(temp, file)
    // Flush the rename on filesystems that support syncing directories.
    let directory
    try { directory = openSync(dirname(file), 'r'); fsyncSync(directory) } catch { /* best effort on unsupported filesystems */ }
    finally { if (directory !== undefined) closeSync(directory) }
  } finally {
    if (fd !== undefined) closeSync(fd)
    try { if (existsSync(temp)) unlinkSync(temp) } catch { /* preserve original failure */ }
  }
}

function ensurePrivateDir(dir) {
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const info = lstatSync(dir)
  if (!info.isDirectory() || info.isSymbolicLink()) throw new Error('relay state directory must be a real directory')
  if (typeof process.getuid === 'function' && info.uid === process.getuid() && (info.mode & 0o077) !== 0) {
    chmodSync(dir, 0o700)
  }
}

function lockState(file) {
  ensurePrivateDir(dirname(file))
  const lock = `${file}.lock`
  const token = randomUUID()
  let fd
  try { fd = openSync(lock, 'wx', 0o600) } catch (error) {
    if (error.code !== 'EEXIST') throw error
    // Serialize stale-lock reclamation via an exclusive guard file to avoid TOCTOU races.
    const reclaim = `${lock}.reclaim`
    let reclaimFd
    try {
      reclaimFd = openSync(reclaim, 'wx', 0o600)
    } catch {
      throw new Error('relay state lock is already held or being reclaimed')
    }
    try {
      const before = lstatSync(lock)
      if (!before.isFile() || before.isSymbolicLink()) throw new Error('relay state lock must be a regular file')
      let record
      try { record = JSON.parse(readFileSync(lock, 'utf8')) } catch { throw new Error('relay state lock is unreadable; inspect it before removing it') }
      if (!Number.isSafeInteger(record.pid) || record.pid < 1) throw new Error('relay state lock has an invalid owner')
      try { process.kill(record.pid, 0); throw new Error('relay state is already in use') } catch (owned) {
        if (owned.code !== 'ESRCH') throw owned
      }
      const after = lstatSync(lock)
      if (!after.isFile() || after.isSymbolicLink() || before.ino !== after.ino || before.mtimeMs !== after.mtimeMs) {
        throw new Error('relay state lock changed; retry starting the relay')
      }
      unlinkSync(lock)
      fd = openSync(lock, 'wx', 0o600)
    } finally {
      closeSync(reclaimFd)
      try { unlinkSync(reclaim) } catch {}
    }
  }
  try { writeFileSync(fd, JSON.stringify({ pid: process.pid, token })); fsyncSync(fd) }
  catch (error) { try { unlinkSync(lock) } catch {} throw error }
  finally { closeSync(fd) }
  return () => {
    try {
      const info = lstatSync(lock)
      if (info.isFile() && !info.isSymbolicLink() && JSON.parse(readFileSync(lock, 'utf8')).token === token) unlinkSync(lock)
    } catch { /* a missing lock requires no cleanup */ }
  }
}

function requestHeaders(input) {
  const connection = String(input.connection ?? '').split(',').map(s => s.trim().toLowerCase())
  const result = {}
  for (const [key, value] of Object.entries(input)) {
    if (value === undefined || HOP_HEADERS.has(key) || connection.includes(key)) continue
    result[key] = Array.isArray(value) ? value.join(', ') : value
  }
  result['accept-encoding'] = 'identity'
  return result
}

function responseHeaders(headers) {
  const connection = String(headers.get('connection') ?? '').split(',').map(s => s.trim().toLowerCase())
  const result = {}
  headers.forEach((value, key) => {
    // fetch returns a decoded stream even when the vendor left an encoding header.
    if (key === 'set-cookie') return
    if (!HOP_HEADERS.has(key) && key !== 'content-encoding' && !connection.includes(key)) result[key] = value
  })
  const cookies = typeof headers.getSetCookie === 'function' ? headers.getSetCookie() : []
  if (cookies.length) result['set-cookie'] = cookies
  else if (headers.get('set-cookie')) result['set-cookie'] = headers.get('set-cookie')
  return result
}

async function readBody(req, maxBytes) {
  const chunks = []
  let bytes = 0
  for await (const chunk of req) {
    bytes += chunk.length
    if (bytes > maxBytes) throw fail(413, 'request body exceeds relay limit')
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

function identity(headers, body) {
  // x-client-request-id can be unique to a request; prefer actual session fields.
  for (const key of SESSION_HEADERS.slice(0, -1)) if (nonempty(headers[key])) return { value: headers[key], usedClientRequestId: false }
  if (nonempty(body.prompt_cache_key)) return { value: body.prompt_cache_key, usedClientRequestId: false }
  if (nonempty(headers['x-client-request-id'])) return { value: headers['x-client-request-id'], usedClientRequestId: true }
  return { value: '', usedClientRequestId: false }
}

function aliasWindowId(value, alias) {
  if (typeof value !== 'string' || !value) return alias
  const sep = value.lastIndexOf(':')
  return sep > 0 ? alias + value.slice(sep) : alias
}

function aliasMetadata(raw, alias, depth = 0) {
  const wasString = typeof raw === 'string'
  if (wasString && !raw) return raw
  let meta = raw
  if (wasString) {
    try { meta = JSON.parse(raw) } catch { return raw }
  }
  if (!object(meta)) return raw
  let changed = false
  const next = { ...meta }
  for (const key of ['session_id', 'thread_id', 'context_window_id', 'root_turn_id', 'parent_thread_id', 'forked_from_thread_id']) {
    if (typeof next[key] === 'string' && next[key]) { next[key] = alias; changed = true }
  }
  for (const key of ['window_id', 'x-codex-window-id']) {
    if (typeof next[key] === 'string' && next[key]) {
      next[key] = aliasWindowId(next[key], alias)
      changed = true
    }
  }
  if (depth < 2 && next['x-codex-turn-metadata'] !== undefined) {
    const nested = aliasMetadata(next['x-codex-turn-metadata'], alias, depth + 1)
    if (nested !== next['x-codex-turn-metadata']) { next['x-codex-turn-metadata'] = nested; changed = true }
  }
  if (!changed) return raw
  return wasString ? JSON.stringify(next) : next
}

function isLimit100Error(buffer) {
  const text = buffer.toString('utf8')
  try {
    const parsed = JSON.parse(text)
    if (object(parsed)) {
      const msg = object(parsed.error) && typeof parsed.error.message === 'string'
        ? parsed.error.message
        : typeof parsed.message === 'string'
          ? parsed.message
          : ''
      return LIMIT_100_RE.test(msg)
    }
  } catch {
    return LIMIT_100_RE.test(text)
  }
  return false
}

async function probeErrorBody(response) {
  const reader = response.body?.getReader()
  const chunks = []
  let size = 0
  if (!reader) return { buffer: Buffer.alloc(0), complete: true, reader: null }
  while (true) {
    const next = await reader.read()
    if (next.done) return { buffer: Buffer.concat(chunks), complete: true, reader }
    const buf = Buffer.from(next.value)
    chunks.push(buf)
    size += buf.length
    if (size > 65536) return { buffer: Buffer.concat(chunks), complete: false, reader }
  }
}

async function* probedStream(probe) {
  if (probe.buffer.length) yield probe.buffer
  if (!probe.complete) while (true) {
    const next = await probe.reader.read()
    if (next.done) break
    yield next.value
  }
}

export function createRelay(rawOptions = {}) {
  const options = normalizedOptions(rawOptions)
  const mediaConverter = rawOptions.mediaConverter ?? null
  if (mediaConverter !== null && (!object(mediaConverter) || typeof mediaConverter.convertBody !== 'function')) {
    throw new TypeError('mediaConverter must expose a convertBody(body, options) function')
  }
  const onEvent = typeof rawOptions.onEvent === 'function' ? rawOptions.onEvent : null
  const recentEvents = []
  const status = {
    service: 'magpie-pirten-continuation',
    ready: false,
    port: options.port,
    requests: 0,
    attempts: 0,
    rotations: 0,
    retries: 0,
    active: 0,
    cancelled: 0,
    failed: 0,
    sessions: 0,
    imagesConverted: 0,
    imagesCacheHits: 0,
    imagesFailed: 0,
    imagesSkipped: 0,
  }
  const recordEvent = (entry) => {
    recentEvents.unshift(entry)
    if (recentEvents.length > 30) recentEvents.length = 30
    if (onEvent) {
      try { onEvent(entry) } catch { /* observer must not break proxying */ }
    }
  }
  const inflight = new Set()
  const activeTasks = new Set()
  let state, unlock, started = false, closing = false

  function reserve(key, forceRotation, previousAlias = null) {
    const old = state.sessions[key]
    // If another concurrent request already rotated past previousAlias, reuse the newer alias.
    const alreadyRotated = Boolean(forceRotation && previousAlias && old && old.alias !== previousAlias)
    const rotated = !alreadyRotated && Boolean(old && (forceRotation || old.count >= options.rotateEvery))
    const row = !old || rotated ? { alias: randomUUID(), count: 1 } : { alias: old.alias, count: old.count + 1 }
    const nextSessions = { ...state.sessions }
    delete nextSessions[key]
    nextSessions[key] = row
    const keys = Object.keys(nextSessions)
    if (keys.length > MAX_SESSIONS) {
      for (let i = 0; i < keys.length - MAX_SESSIONS; i++) delete nextSessions[keys[i]]
    }
    const next = { version: 1, sessions: nextSessions }
    // Commit a request reservation before forwarding it, including parallel calls.
    atomicSave(options.stateFile, next)
    state = next
    status.sessions = Object.keys(state.sessions).length
    if (rotated) status.rotations++
    return { alias: row.alias, rotated }
  }

  const server = http.createServer((req, res) => {
    const task = (async () => {
    let controller, timeout
    let clientAborted = false
    let timedOut = false
    const startedAt = Date.now()
    let eventRecorded = false
    let reqRotated = false
    let reqRetried = false
    let reqImagesConverted = 0
    let reqImagesFailed = 0
    const json = (code, value) => { res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store' }); res.end(JSON.stringify(value)) }
    try {
      if (req.headers.origin) throw fail(403, 'browser-origin requests are not accepted')
      let url
      try { url = new URL(req.url ?? '/', 'http://127.0.0.1') } catch { throw fail(400, 'invalid request URL') }
      if (req.method === 'GET' && url.pathname === '/health') { json(200, { ...status, recentEvents: recentEvents.slice(0, 15) }); return }
      if (req.method !== 'POST' || url.pathname !== '/v1/responses') throw fail(404, 'endpoint not found')
      if (!status.ready || closing) throw fail(503, 'relay is not ready')
      if (!nonempty(req.headers.authorization)) throw fail(401, 'Authorization header required')
      if (inflight.size >= options.maxInflight) throw fail(503, 'relay concurrency limit reached')
      controller = new AbortController()
      timeout = setTimeout(() => { timedOut = true; controller.abort() }, options.timeoutMs)
      inflight.add(controller)
      status.active++
      req.once('aborted', () => { clientAborted = true; controller.abort() })
      res.once('close', () => { if (!res.writableFinished) { clientAborted = true; controller.abort() } })
      const bytes = await readBody(req, options.maxBodyBytes)
      let body
      try { body = JSON.parse(bytes.toString('utf8')) } catch { throw fail(400, 'request body must be valid JSON') }
      if (!object(body)) throw fail(400, 'request body must be a JSON object')
      if (body.previous_response_id || body.conversation) throw fail(409, 'relay requires complete input history without previous_response_id or conversation')
      if (!Array.isArray(body.input) && typeof body.input !== 'string') throw fail(400, 'complete input history is required')
      const headers = requestHeaders(req.headers)
      const idInfo = identity(headers, body)
      if (!idInfo.value) throw fail(409, 'a stable session header or prompt_cache_key is required')
      const key = createHash('sha256').update(idInfo.value).digest('hex')
      let effectiveBody = body
      let baseBytes = bytes
      let mediaChanged = false
      if (mediaConverter) {
        const mediaResult = await mediaConverter.convertBody(body, { signal: controller.signal })
        status.imagesConverted += Number(mediaResult?.converted) || 0
        status.imagesCacheHits += Number(mediaResult?.cacheHits) || 0
        status.imagesFailed += Number(mediaResult?.failed) || 0
        status.imagesSkipped += Number(mediaResult?.skipped) || 0
        reqImagesConverted = Number(mediaResult?.converted) || 0
        reqImagesFailed = Number(mediaResult?.failed) || 0
        if (mediaResult?.changed) {
          effectiveBody = mediaResult.body
          mediaChanged = true
          baseBytes = Buffer.from(JSON.stringify(effectiveBody))
        }
      }
      const rewriteCacheKey = nonempty(effectiveBody.prompt_cache_key)
      status.requests++
      let lastAlias = null
      for (let attempt = 0; attempt < 2; attempt++) {
        controller.signal.throwIfAborted()
        const reservation = reserve(key, attempt > 0, lastAlias)
        const alias = reservation.alias
        lastAlias = alias
        if (reservation.rotated) reqRotated = true
        const outgoingHeaders = { ...headers, session_id: alias, 'x-session-id': alias }
        for (const name of SESSION_HEADERS) {
          if (name === 'x-client-request-id' && !idInfo.usedClientRequestId && headers[name] !== idInfo.value) continue
          if (Object.hasOwn(headers, name)) outgoingHeaders[name] = alias
        }
        // Codex also carries its conversation identity in these fields; rewrite them
        // together with the alias so upstream actually sees a new session.
        if (Object.hasOwn(headers, 'x-codex-window-id')) outgoingHeaders['x-codex-window-id'] = aliasWindowId(headers['x-codex-window-id'], alias)
        if (Object.hasOwn(headers, 'x-codex-turn-metadata')) outgoingHeaders['x-codex-turn-metadata'] = aliasMetadata(headers['x-codex-turn-metadata'], alias)
        if (Object.hasOwn(headers, 'x-codex-parent-thread-id')) outgoingHeaders['x-codex-parent-thread-id'] = aliasWindowId(headers['x-codex-parent-thread-id'], alias)
        if (Object.hasOwn(headers, 'x-codex-root-turn-id')) outgoingHeaders['x-codex-root-turn-id'] = alias
        const outgoingBody = { ...effectiveBody }
        let outgoingChanged = rewriteCacheKey
        if (rewriteCacheKey) outgoingBody.prompt_cache_key = alias
        const clientMetadata = outgoingBody.client_metadata
        if ((typeof clientMetadata === 'string' && clientMetadata) || object(clientMetadata)) {
          const metadata = aliasMetadata(clientMetadata, alias)
          if (metadata !== clientMetadata) {
            outgoingBody.client_metadata = metadata
            outgoingChanged = true
          }
        }
        const outgoing = outgoingChanged
          ? Buffer.from(JSON.stringify(outgoingBody))
          : (mediaChanged ? baseBytes : bytes)
        status.attempts++
        const target = new URL(options.target)
        target.search = url.search
        const response = await fetch(target, { method: 'POST', headers: outgoingHeaders, body: outgoing, redirect: 'manual', signal: controller.signal })
        let probe
        if (response.status === 400) {
          probe = await probeErrorBody(response)
          if (attempt === 0 && probe.complete && isLimit100Error(probe.buffer)) {
            await probe.reader?.cancel().catch(() => {})
            status.retries++
            reqRetried = true
            continue
          }
        }
        const category = response.status >= 200 && response.status < 300
          ? 'ok'
          : response.status === 403
            ? 'no_subscription'
            : (probe && isLimit100Error(probe.buffer))
              ? 'session_100'
              : (probe && /本站只收文本/.test(probe.buffer.toString('utf8')))
                ? 'image_blocked'
                : 'other_err'
        res.writeHead(response.status, responseHeaders(response.headers))
        res.flushHeaders()
        if (probe) await pipeline(Readable.from(probedStream(probe)), res, { signal: controller.signal })
        else if (response.body) await pipeline(Readable.fromWeb(response.body), res, { signal: controller.signal })
        else res.end()
        recordEvent({
          time: new Date().toISOString(),
          status: response.status,
          category,
          rotated: reqRotated,
          retried: reqRetried,
          imagesConverted: reqImagesConverted,
          imagesFailed: reqImagesFailed,
          ms: Date.now() - startedAt,
        })
        eventRecorded = true
        return
      }
    } catch (error) {
      const isClientCancel = Boolean(clientAborted && !timedOut && !error.status)
      if (isClientCancel) status.cancelled++
      else status.failed++
      const code = isClientCancel ? 499 : (error.status ?? (controller?.signal.aborted ? 504 : 502))
      if (!eventRecorded && req.method === 'POST' && (req.url ?? '').startsWith('/v1/responses')) {
        recordEvent({
          time: new Date().toISOString(),
          status: code,
          category: (isClientCancel || code === 504) ? 'cancelled' : 'other_err',
          rotated: reqRotated,
          retried: reqRetried,
          imagesConverted: reqImagesConverted,
          imagesFailed: reqImagesFailed,
          ms: Date.now() - startedAt,
        })
      }
      if (!res.headersSent && !res.destroyed) {
        json(code, { error: { message: error.status ? error.message : isClientCancel ? 'request cancelled by client' : code === 504 ? 'relay request timed out or was cancelled' : 'relay could not forward request' } })
      } else if (!res.destroyed) res.destroy()
    } finally {
      clearTimeout(timeout)
      if (controller) { inflight.delete(controller); status.active-- }
    }
    })()
    activeTasks.add(task)
    task.finally(() => activeTasks.delete(task))
  })
  server.headersTimeout = Math.min(30000, options.timeoutMs)
  server.requestTimeout = options.timeoutMs

  return {
    status, stateFile: options.stateFile, server,
    async start() {
      if (started) throw new Error('relay has already been started')
      if (closing) throw new Error('relay is closing')
      started = true
      try {
        unlock = lockState(options.stateFile)
        state = existsSync(options.stateFile) ? validateState(JSON.parse(readFileSync(options.stateFile, 'utf8'))) : { version: 1, sessions: {} }
        status.sessions = Object.keys(state.sessions).length
        const address = await new Promise((resolveListen, rejectListen) => {
          const error = value => { server.off('listening', listening); rejectListen(value) }
          const listening = () => { server.off('error', error); resolveListen(server.address()) }
          server.once('error', error); server.once('listening', listening); server.listen(options.port, '127.0.0.1')
        })
        if (closing) {
          await new Promise(resolveClose => { server.close(resolveClose); server.closeAllConnections?.() })
          throw new Error('relay closed during startup')
        }
        status.ready = true
        status.port = address.port
        return address
      } catch (error) { unlock?.(); unlock = undefined; throw error }
    },
    async close() {
      closing = true
      status.ready = false
      for (const controller of inflight) controller.abort()
      if (server.listening) await new Promise(resolveClose => { server.close(resolveClose); server.closeAllConnections?.() })
      if (activeTasks.size > 0) {
        let grace
        await Promise.race([
          Promise.allSettled(Array.from(activeTasks)),
          new Promise(r => { grace = setTimeout(r, 3000) }),
        ])
        clearTimeout(grace)
      }
      unlock?.(); unlock = undefined
    },
  }
}
