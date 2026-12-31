import { clientKey } from './services/selectors.js'
import { createServer } from 'node:http'
import { mkdirSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { DatabaseSync } from 'node:sqlite'
import { createHash, pbkdf2Sync, randomBytes, timingSafeEqual } from 'node:crypto'
import * as domain from './services/domain.js'
import { seed } from './mock/seed.js'

try {
  const env = await import('node:fs/promises')
  const text = await env.readFile(new URL('./.env', import.meta.url), 'utf8')
  for (const line of text.split(/\r?\n/)) {
    const match = line.match(/^([A-Z0-9_]+)=(.*)$/)
    if (match && process.env[match[1]] === undefined) process.env[match[1]] = match[2]
  }
} catch {}

const adminMobile = process.env.ADMIN_MOBILE
const adminPasswordHash = createHash('sha256').update(process.env.ADMIN_PASSWORD || '').digest()
const sessions = new Map()
const cookieName = 'amrut_session'
function sessionFor(req) {
  const token = (req.headers.cookie || '').split(';').map(value => value.trim())
    .find(value => value.startsWith(cookieName + '='))?.slice(cookieName.length + 1)
  const session = sessions.get(token)
  if (!session || session.expires < Date.now()) { sessions.delete(token); return false }
  if (session.role === 'Client' && req.url === '/api/auth/session') {
    const { clients } = JSON.parse(select.get().data)
    const client = clients?.find(row => row.id === session.clientId && row.status === 'Active')
    if (!client || !clientKey(client.name) || clients.filter(row => clientKey(row.name) === clientKey(client.name)).length !== 1) {
      sessions.delete(token)
      return false
    }
    session.name = client.name
  }
  return { authenticated: true, ...session }
}

mkdirSync(new URL('./data/', import.meta.url), { recursive: true })
const db = new DatabaseSync(process.env.AMRUT_DB || fileURLToPath(new URL('./data/amrut.sqlite', import.meta.url)))
db.exec('PRAGMA busy_timeout=5000')
db.exec('CREATE TABLE IF NOT EXISTS workspace (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, data TEXT NOT NULL)')
const select = db.prepare('SELECT revision, data FROM workspace WHERE id=1')
if (!select.get()) db.prepare('INSERT OR IGNORE INTO workspace VALUES (1, 0, ?)').run(JSON.stringify(seed()))
const update = db.prepare('UPDATE workspace SET data=?, revision=revision+1 WHERE id=1 AND revision=?')
// Domain mutations read and write synchronously in a single event-loop turn.
let baseRevision
domain.useDatabase({
  read() {
    const row = select.get()
    baseRevision = row.revision
    return domain.normalizeMachineState(JSON.parse(row.data))
  },
  write(data) {
    if (!update.run(JSON.stringify(data), baseRevision).changes) {
      throw Object.assign(new Error('Data changed during save. Refresh and retry.'), { status: 409 })
    }
  },
})

const heartbeatKeys = JSON.parse(process.env.AMRUT_HEARTBEAT_KEYS || '{}')
function clientWorkspace(data, session) {
  const client = data.clients?.find(row => row.id === session.clientId && row.status === 'Active')
  const key = clientKey(client?.name)
  if (!key || data.clients.filter(row => clientKey(row.name) === key).length !== 1) return null
  const projects = data.projects.filter(row => row.status !== 'Archived' && clientKey(row.client) === key)
    .map(row => ({ ...row, client: client.name }))
  const projectIds = new Set(projects.map(row => row.id))
  const devices = data.devices.filter(row => row.status !== 'Archived' && projectIds.has(row.projectId))
  const owners = new Map(devices.map(row => [row.id, row.projectId]))
  const owned = row => owners.has(row.deviceId) && (!row.projectId || owners.get(row.deviceId) === row.projectId)
  const related = row => row.deviceId ? owned(row) : projectIds.has(row.projectId)
  const { company, currency, dateFormat, amount, duration } = data.settings
  return { version: data.version, clients: [client], projects, devices, users: [], activity: [],
    transactions: data.transactions.filter(owned), sessions: data.sessions.filter(owned),
    alerts: data.alerts.filter(related), scans: data.scans.filter(related),
    settings: { company, currency, dateFormat, amount, duration } }
}
const methods = {
  clients: ['save', 'archive'], projects: ['save', 'update'],
  devices: ['save', 'register', 'update', 'changePcb', 'assign', 'simulate'],
  configuration: ['save'], qr: ['update', 'scan'], payments: ['begin', 'reconcile'],
  notifications: ['mark'], users: ['save'], settings: ['save', 'reset'],
}
const routes = new Map(Object.entries(methods).flatMap(([name, actions]) =>
  actions.map(action => ['/api/' + name + '/' + action, domain[name][action]])))

const server = createServer(async (req, res) => {
  function send(status, body) {
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' })
    res.end(JSON.stringify(body, (key, value) => ['passwordCredential', 'password'].includes(key) ? undefined : value))
  }
  if (!['localhost', '127.0.0.1'].includes((req.headers.host || '').split(':')[0])) return send(403, { error: 'Local access only.' })
  try {
    if (req.method === 'POST' && req.url === '/api/auth/login') {
      const chunks = []
      for await (const chunk of req) chunks.push(chunk)
      const { mobile, password } = JSON.parse(Buffer.concat(chunks).toString())
      const passwordHash = createHash('sha256').update(String(password || '')).digest()
      let identity = String(mobile || '') === adminMobile && timingSafeEqual(passwordHash, adminPasswordHash)
        ? { name: 'Super Admin', role: 'Super Admin' } : null
      if (!identity) {
        const data = JSON.parse(select.get().data)
        const client = data.clients.find(row => row.status !== 'Archived' && row.phone === String(mobile || ''))
        const credential = client?.passwordCredential
        if (credential?.algorithm === 'PBKDF2-SHA-256' && credential.iterations === 210000 && /^[a-f0-9]{32}$/i.test(credential.salt || '') && /^[a-f0-9]{64}$/i.test(credential.hash || '')) {
          const candidate = pbkdf2Sync(String(password || ''), Buffer.from(credential.salt, 'hex'), credential.iterations, 32, 'sha256')
          if (timingSafeEqual(candidate, Buffer.from(credential.hash, 'hex'))) identity = { name: client.name, role: 'Client', clientId: client.id }
        }
      }
      if (!identity) return send(401, { error: 'Mobile number or password is incorrect.' })
      const token = randomBytes(32).toString('hex')
      sessions.set(token, { expires: Date.now() + 8 * 60 * 60 * 1000, ...identity })
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store',
        'Set-Cookie': `${cookieName}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800` })
      return res.end(JSON.stringify({ authenticated: true, ...identity }))
    }
    if (req.url === '/api/auth/session' && req.method === 'GET') return send(200, sessionFor(req) || { authenticated: false })
    if (req.url === '/api/auth/logout' && req.method === 'POST') {
      const token = (req.headers.cookie || '').split(';').map(value => value.trim())
        .find(value => value.startsWith(cookieName + '='))?.slice(cookieName.length + 1)
      sessions.delete(token)
      res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': `${cookieName}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0` })
      return res.end(JSON.stringify({ authenticated: false }))
    }
    if (req.method === 'POST' && req.url.startsWith('/api/heartbeat/')) {
      const id = decodeURIComponent(req.url.slice('/api/heartbeat/'.length))
      const key = Object.hasOwn(heartbeatKeys, id) && heartbeatKeys[id]
      const digest = text => createHash('sha256').update(text).digest()
      if (typeof key !== 'string' || !key || !timingSafeEqual(digest('Bearer ' + key), digest(req.headers.authorization || ''))) {
        return send(401, { error: 'Invalid device credentials.' })
      }
      await domain.devices.heartbeat(id)
      return send(200, { serverTime: Date.now() })
    }
    const session = sessionFor(req)
    if (!session) return send(401, { error: 'Please sign in to continue.' })
    if (req.headers['x-workspace-account'] && req.headers['x-workspace-account'] !== (session.clientId || session.role)) {
      return send(401, { error: 'Account changed.' })
    }
    let result
    if (!(req.method === 'GET' && req.url === '/api/state')) {
      if (session.role !== 'Super Admin') return send(403, { error: 'Read-only client account.' })
      const action = routes.get(req.url)
      if (req.method !== 'POST' || !action) return send(404, { error: 'Unknown endpoint.' })
      if (req.headers['content-type']?.split(';')[0] !== 'application/json') return send(415, { error: 'JSON required.' })
      const chunks = []
      let size = 0
      for await (const chunk of req) {
        size += chunk.length
        if (size > 8 * 1024 * 1024) return send(413, { error: 'Request too large.' })
        chunks.push(chunk)
      }
      const args = JSON.parse(Buffer.concat(chunks).toString())
      if (!Array.isArray(args)) return send(400, { error: 'Expected an argument list.' })
      if (req.url === '/api/clients/save' && String(args[0]?.phone).trim() === adminMobile) {
        return send(400, { error: 'This mobile number is already in use.' })
      }
      result = await action(...(req.url === '/api/payments/reconcile' ? [] : args))
    }
    const { revision, data } = select.get()
    const { archivedMaintenance, ...workspace } = domain.normalizeMachineState(JSON.parse(data))
    const scoped = session.role === 'Client' ? clientWorkspace(workspace, session) : workspace
    if (!scoped) return send(401, { error: 'Client account unavailable.' })
    send(200, { revision, data: scoped, result, serverTime: Date.now(), account: session.clientId || session.role })
  } catch (error) {
    send(error.status || 400, { error: error.message })
  }
})
server.listen(Number(process.env.PORT || 4100), '127.0.0.1', () => console.log('Local API listening on port', server.address().port))
