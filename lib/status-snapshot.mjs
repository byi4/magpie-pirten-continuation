/** Builds a redacted monitoring snapshot for the Magpie plugin page.
 * Contains only counters, status codes, truncated hashes, and timings —
 * never prompts, responses, credentials, aliases, or raw session IDs.
 */
import { existsSync, lstatSync, mkdirSync, openSync, closeSync, readdirSync, readFileSync, readSync, renameSync, statSync, unlinkSync, writeFileSync, fsyncSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { homedir } from 'node:os'
import { randomUUID } from 'node:crypto'

const USAGE_TAIL_BYTES = 2 * 1024 * 1024
const CACHED_MEDIA_RE = /^[a-f0-9]{64}\.(png|jpg|webp|gif|bmp|tiff|mp3|wav|ogg|opus|flac|aac|m4a|webm|mp4|mov|mkv|avi|mpeg|pdf|txt|md|csv|json|xml|zip|docx|xlsx|pptx)$/
const MAX_USAGE_EVENTS = 15

function classifyError(status, err) {
  const msg = String(err || '')
  if (status >= 200 && status < 300) return 'ok'
  if (status === 499) return 'cancelled'
  if (status === 403) return 'no_subscription'
  if (/本会话累计调用已达\s*100\s*次上限|当前会话已达\s*100\s*轮上限/.test(msg)) return 'session_100'
  if (/本站只收文本/.test(msg)) return 'image_blocked'
  if (status >= 400) return 'other_err'
  return 'unknown'
}

function readJsonTail(filePath, maxBytes = USAGE_TAIL_BYTES) {
  if (!existsSync(filePath)) return []
  let size = 0
  try { size = statSync(filePath).size } catch { return [] }
  if (size <= 0) return []
  const start = Math.max(0, size - maxBytes)
  const buf = Buffer.alloc(size - start)
  let fd
  try {
    fd = openSync(filePath, 'r')
    const bytesRead = requireReadSync(fd, buf, start)
    const text = buf.subarray(0, bytesRead).toString('utf8')
    const lines = text.split('\n')
    if (start > 0) lines.shift()
    return lines
  } catch {
    return []
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

function requireReadSync(fd, buf, position) {
  let offset = 0
  while (offset < buf.length) {
    const n = readSync(fd, buf, offset, buf.length - offset, position + offset)
    if (n <= 0) break
    offset += n
  }
  return offset
}

function readSessionsSummary(stateFile, rotateEvery) {
  if (!existsSync(stateFile)) return { total: 0, maxCount: 0, items: [] }
  try {
    const raw = JSON.parse(readFileSync(stateFile, 'utf8'))
    if (!raw || raw.version !== 1 || !raw.sessions || typeof raw.sessions !== 'object') {
      return { total: 0, maxCount: 0, items: [] }
    }
    const items = []
    let maxCount = 0
    for (const [key, row] of Object.entries(raw.sessions)) {
      if (!/^[a-f0-9]{64}$/.test(key) || !row || !Number.isSafeInteger(row.count) || row.count < 0) continue
      if (row.count > maxCount) maxCount = row.count
      const ratio = rotateEvery > 0 ? Math.min(1.5, row.count / rotateEvery) : 0
      items.push({
        idShort: key.slice(0, 8),
        count: row.count,
        rotateEvery,
        remaining: Math.max(0, rotateEvery - row.count),
        ratio: Number(ratio.toFixed(3)),
        state: row.count >= rotateEvery ? 'rotate' : row.count >= Math.floor(rotateEvery * 0.8) ? 'near' : 'ok',
      })
    }
    items.sort((a, b) => b.count - a.count)
    return { total: items.length, maxCount, items: items.slice(0, 20) }
  } catch {
    return { total: 0, maxCount: 0, items: [] }
  }
}

function readMediaCacheSummary(mediaDir) {
  if (!existsSync(mediaDir)) return { count: 0, totalKB: 0 }
  try {
    let count = 0
    let totalBytes = 0
    for (const name of readdirSync(mediaDir)) {
      if (!CACHED_MEDIA_RE.test(name)) continue
      const info = lstatSync(join(mediaDir, name))
      if (!info.isFile() || info.isSymbolicLink()) continue
      count++
      totalBytes += info.size
    }
    return { count, totalKB: Math.round(totalBytes / 1024) }
  } catch {
    return { count: 0, totalKB: 0 }
  }
}

function readUsageSummary(usageFile) {
  const counts = { total: 0, ok: 0, session100: 0, imageBlocked: 0, noSub403: 0, cancelled: 0, otherErr: 0 }
  const recent = []
  const lines = readJsonTail(usageFile)
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim()
    if (!line) continue
    let d
    try { d = JSON.parse(line) } catch { continue }
    if (d.provider !== 'pirten') continue
    counts.total++
    const status = Number(d.status) || 0
    const category = classifyError(status, d.err || d.error)
    if (category === 'ok') counts.ok++
    else if (category === 'session_100') counts.session100++
    else if (category === 'image_blocked') counts.imageBlocked++
    else if (category === 'no_subscription') counts.noSub403++
    else if (category === 'cancelled') counts.cancelled++
    else counts.otherErr++
    if (recent.length < MAX_USAGE_EVENTS) {
      recent.push({
        time: typeof d.t === 'string' ? d.t : '',
        status,
        category,
        ms: typeof d.ms === 'number' && Number.isFinite(d.ms) ? Math.round(d.ms) : null,
        imageBytes: Number(d.up_parts?.images) || 0,
        upBytes: Number(d.up_bytes) || 0,
        sessionShort: typeof d.session === 'string' ? d.session.slice(0, 8) : '',
      })
    }
  }
  return { counts, recent }
}

function readProviderRoutingStatus(providersFile, relayPort) {
  if (!existsSync(providersFile)) return { routedToRelay: null, endpointLabel: '' }
  try {
    const parsed = JSON.parse(readFileSync(providersFile, 'utf8'))
    const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.providers) ? parsed.providers : Object.values(parsed || {})
    const pirten = list.find(item => item && item.id === 'pirten')
    if (!pirten) return { routedToRelay: false, endpointLabel: '未找到 pirten 供应商' }
    const rawUrl = String(pirten.responses || pirten.baseURL || pirten.url || '')
    let origin = ''
    try { const u = new URL(rawUrl); origin = `${u.origin}${u.pathname}` } catch { origin = '' }
    const expected = `http://127.0.0.1:${relayPort}`
    return { routedToRelay: origin.startsWith(expected), endpointLabel: origin }
  } catch {
    return { routedToRelay: null, endpointLabel: '' }
  }
}

export function buildSnapshot({
  relayStatus,
  recentEvents = [],
  config,
  stateFile = join(homedir(), '.config', 'magpie', 'pirten-continuation', 'sessions.json'),
  mediaCacheDir = join(homedir(), '.config', 'magpie', 'pirten-continuation', 'media'),
  usageFile = join(homedir(), '.config', 'magpie', 'usage.jsonl'),
  providersFile = join(homedir(), '.config', 'magpie', 'providers.json'),
  relayReused = false,
}) {
  const rotateEvery = config.rotateEvery ?? 90
  const routing = readProviderRoutingStatus(providersFile, relayStatus?.port ?? config.port ?? 18886)
  return {
    service: 'magpie-pirten-continuation',
    generatedAt: new Date().toISOString(),
    relayReused,
    config: {
      enabled: config.enabled !== false,
      triggerTurns: config.triggerTurns ?? 90,
      maxRetainedTurns: config.maxRetainedTurns ?? 14,
      rotateEvery,
      port: relayStatus?.port ?? config.port ?? 18886,
      visionMode: config.visionMode ?? 'cache',
      stripContinuationFields: config.stripContinuationFields === true,
      rotatePromptCacheKey: config.rotatePromptCacheKey === true,
      upstreamLabel: config.upstreamLabel ?? 'https://free.pirten.com/v1/responses',
    },
    routing,
    relay: {
      ready: Boolean(relayStatus?.ready),
      port: relayStatus?.port ?? config.port ?? 18886,
      requests: Number(relayStatus?.requests) || 0,
      attempts: Number(relayStatus?.attempts) || 0,
      rotations: Number(relayStatus?.rotations) || 0,
      retries: Number(relayStatus?.retries) || 0,
      active: Number(relayStatus?.active) || 0,
      cancelled: Number(relayStatus?.cancelled) || 0,
      failed: Number(relayStatus?.failed) || 0,
      sessions: Number(relayStatus?.sessions) || 0,
      imagesConverted: Number(relayStatus?.imagesConverted) || 0,
      imagesCacheHits: Number(relayStatus?.imagesCacheHits) || 0,
      imagesFailed: Number(relayStatus?.imagesFailed) || 0,
      imagesSkipped: Number(relayStatus?.imagesSkipped) || 0,
    },
    sessions: readSessionsSummary(stateFile, rotateEvery),
    mediaCache: readMediaCacheSummary(mediaCacheDir),
    recentRelayEvents: recentEvents.slice(0, 15),
    usage: readUsageSummary(usageFile),
  }
}

export function writeDataScriptAtomic(filePath, snapshot) {
  mkdirSync(dirname(filePath), { recursive: true, mode: 0o755 })
  const safeJson = JSON.stringify(snapshot).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029')
  const payload = `globalThis.__PIRTEN_CONT_DATA__ = ${safeJson};\n`
  const tmpPath = `${filePath}.${process.pid}.${randomUUID()}.tmp`
  let fd
  try {
    fd = openSync(tmpPath, 'wx', 0o644)
    writeFileSync(fd, payload, 'utf8')
    fsyncSync(fd)
    closeSync(fd)
    fd = undefined
    renameSync(tmpPath, filePath)
  } finally {
    if (fd !== undefined) closeSync(fd)
    try { if (existsSync(tmpPath)) unlinkSync(tmpPath) } catch {}
  }
}
